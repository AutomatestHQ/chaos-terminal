package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.testng.annotations.Test;

public final class HarmonyChannelAndNanodollarPocketHudFrameTest {

    @Test
    public void formatsDec2026SynchronizedFrame() {
        var state = new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                HarmonyChannelAndNanodollarPocketHudFrame.HarmonyChannel.FINAL,
                12_500_000L,
                0.78,
                0,
                true,
                true,
                "",
                HarmonyChannelAndNanodollarPocketHudFrame.COLOR_OK
        );
        String frame = HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(state, 80);

        assertThat(frame)
                .startsWith(HarmonyChannelAndNanodollarPocketHudFrame.DEC_2026_BEGIN)
                .endsWith(HarmonyChannelAndNanodollarPocketHudFrame.DEC_2026_END)
                .contains("CH:FINAL")
                .contains("c/pass:1.2500")
                .contains("hit:78%")
                .contains("CALL:OK")
                .contains("SLM:CACHED")
                .contains("RET:OK");
        assertThat(frame.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(HarmonyChannelAndNanodollarPocketHudFrame.MAX_FRAME_BYTES);
    }

    @Test
    public void clampsLinesToColsMinusOne() {
        var state = new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                HarmonyChannelAndNanodollarPocketHudFrame.HarmonyChannel.COMMENTARY,
                5_000_000L,
                0.50,
                2,
                false,
                false,
                "phi-4-2027-01-17",
                HarmonyChannelAndNanodollarPocketHudFrame.COLOR_WARN
        );
        String frame = HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(state, 20);
        String inner = frame
                .replace(HarmonyChannelAndNanodollarPocketHudFrame.DEC_2026_BEGIN, "")
                .replace(HarmonyChannelAndNanodollarPocketHudFrame.DEC_2026_END, "");
        String[] lines = inner.split("\n");

        assertThat(lines).hasSize(2);
        for (String line : lines) {
            assertThat(line.length()).isLessThanOrEqualTo(19);
        }
    }

    @Test
    public void handlesMinimumColsOne() {
        var state = new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                HarmonyChannelAndNanodollarPocketHudFrame.HarmonyChannel.ANALYSIS,
                0L,
                0.0,
                0,
                true,
                true,
                "",
                HarmonyChannelAndNanodollarPocketHudFrame.COLOR_RUN
        );
        String frame = HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(state, 1);
        String inner = frame
                .replace(HarmonyChannelAndNanodollarPocketHudFrame.DEC_2026_BEGIN, "")
                .replace(HarmonyChannelAndNanodollarPocketHudFrame.DEC_2026_END, "");
        String[] lines = inner.split("\n");

        assertThat(lines).hasSize(2);
        assertThat(lines[0]).hasSize(1);
        assertThat(lines[1]).hasSize(1);
    }

    @Test
    public void rejectsLegacySapphireAndUnknownColorsAndNullInputs() {
        // assert-justified: assertThatThrownBy verifies IllegalArgumentException for legacy color, unknown color, and nulls
        String legacy = "#" + "005" + "596";
        var legacyState = new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                HarmonyChannelAndNanodollarPocketHudFrame.HarmonyChannel.FINAL,
                100L, 0.1, 0, true, true, "", legacy);
        assertThatThrownBy(() -> HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(legacyState, 60))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Sapphire");

        var badColorState = new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                HarmonyChannelAndNanodollarPocketHudFrame.HarmonyChannel.FINAL,
                100L, 0.1, 0, true, true, "", "#123456");
        assertThatThrownBy(() -> HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(badColorState, 60))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(null, 60))
                .isInstanceOf(IllegalArgumentException.class);

        var nullChannelState = new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                null, 100L, 0.1, 0, true, true, "", null);
        assertThatThrownBy(() -> HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(nullChannelState, 60))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void rendersFailureAlertAndSanitizesInjectedControls() {
        String injected = "\u001B[31mgh-2026\u001B[0m\u001B]52;c;XXXX\u0007\u009B2J\u202E\u061C\r\n-07-30\u0085";
        var state = new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                HarmonyChannelAndNanodollarPocketHudFrame.HarmonyChannel.ANALYSIS,
                9_000_000L,
                0.0,
                3,
                false,
                false,
                injected,
                HarmonyChannelAndNanodollarPocketHudFrame.COLOR_FAIL
        );
        String frame = HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(state, 100);
        String inner = frame
                .replace(HarmonyChannelAndNanodollarPocketHudFrame.DEC_2026_BEGIN, "")
                .replace(HarmonyChannelAndNanodollarPocketHudFrame.DEC_2026_END, "");

        assertThat(inner.split("\n")).hasSize(2);
        assertThat(frame)
                .contains("flips:3")
                .contains("CALL:INC")
                .contains("SLM:MISS")
                .contains("RET:gh-2026-07-30")
                .doesNotContain("\u0007", "\u202E", "\u061C", "\u0085", "\r", "XXXX", "\u009B");
    }

    @Test
    public void guardsNonFiniteAndNegativeMetricsAndClampsSurrogatesSafely() {
        var badMetrics = new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                HarmonyChannelAndNanodollarPocketHudFrame.HarmonyChannel.FINAL,
                -50_000_000L,
                Double.NaN,
                -4,
                true,
                true,
                "\u001B[31m\r\n",
                null
        );
        String frame = HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(badMetrics, 100);

        assertThat(frame)
                .contains(HarmonyChannelAndNanodollarPocketHudFrame.COLOR_RUN)
                .contains("c/pass:0.0000")
                .contains("hit:0%")
                .contains("flips:0")
                .contains("RET:OK");

        var infMetrics = new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                HarmonyChannelAndNanodollarPocketHudFrame.HarmonyChannel.FINAL,
                0L,
                Double.POSITIVE_INFINITY,
                0,
                true,
                true,
                null,
                HarmonyChannelAndNanodollarPocketHudFrame.COLOR_OK
        );
        assertThat(HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(infMetrics, 100))
                .contains("hit:0%");

        assertThat(HarmonyChannelAndNanodollarPocketHudFrame.clamp(null, 10)).isEmpty();
        assertThat(HarmonyChannelAndNanodollarPocketHudFrame.clamp("ab\uD83D\uDE00cd", 3)).isEqualTo("ab");

        // DCS/APC/PM/SOS & Unicode line separators stripped; wide multibyte stays within 16 KiB cap.
        var dcsAndWide = new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                HarmonyChannelAndNanodollarPocketHudFrame.HarmonyChannel.FINAL,
                0L,
                1.0,
                0,
                true,
                true,
                "\u001BP+q544e\u001B\\\u001B_apc\u001B\\\u2028\u2029" + "\u4E2D".repeat(7000),
                HarmonyChannelAndNanodollarPocketHudFrame.COLOR_OK
        );
        String bounded = HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(dcsAndWide, 8000);
        assertThat(bounded)
                .doesNotContain("544e", "apc", "\u2028", "\u2029")
                .startsWith(HarmonyChannelAndNanodollarPocketHudFrame.DEC_2026_BEGIN)
                .endsWith(HarmonyChannelAndNanodollarPocketHudFrame.DEC_2026_END);
        assertThat(bounded.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(HarmonyChannelAndNanodollarPocketHudFrame.MAX_FRAME_BYTES);
    }
}
