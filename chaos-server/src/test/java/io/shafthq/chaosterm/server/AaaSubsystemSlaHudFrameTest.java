package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.testng.annotations.Test;

// assert-justified: comprehensive AssertJ assertions for aaa-sla-hud/v1 frame contract
public class AaaSubsystemSlaHudFrameTest {

    @Test
    public void stripsAnsiAndOsc52AndFitsBudget() {
        // assert-justified: verifies ANSI/OSC stripping, budget, and zero legacy sapphire
        String raw = "\u001B[31mJoltPhysics\u001B[0m\u001B]52;c;dGVzdA==\u0007";
        String frame = AaaSubsystemSlaHudFrame.formatFrame(raw, 3.15d, "ok", true);
        assertThat(frame)
                .contains("\"schema\":\"aaa-sla-hud/v1\"")
                .contains("\"subsystem\":\"JoltPhysics\"")
                .contains("\"badge\":\"#22C55E\"")
                .contains("\"sigwinch\":0")
                .doesNotContain("\u001B")
                .doesNotContain("\u0007")
                .doesNotContain("dGVzdA==");
        assertThat(frame.toUpperCase(Locale.ROOT)).doesNotContain("#005596");
        assertThat(frame.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(AaaSubsystemSlaHudFrame.MAX_UTF8_BYTES);
    }

    @Test
    public void stripsStOscCsiDcsApcBidiAndLoneSurrogates() {
        // assert-justified: verifies crossed-ST OSC, CSI private params, bidi, and unpaired surrogate replacement
        String raw = "\u001B[38:2::255:0:0m\u009B>1uMesh\"Opt\\\u202E\u2066\uD800\u001B]52;c;SECRET\u001B\\";
        String frame = AaaSubsystemSlaHudFrame.formatFrame(raw, Double.NaN, "err", true);
        assertThat(frame)
                .contains("\"subsystem\":\"Mesh\\\"Opt\\\\\uFFFD\"")
                .contains("\"p99_ms\":-1.00")
                .contains("\"status\":\"ERROR\"")
                .contains("\"badge\":\"#F87171\"")
                .doesNotContain("SECRET")
                .doesNotContain("\u202E")
                .doesNotContain("\u2066")
                .doesNotContain("\uD800");
        assertThat(AaaSubsystemSlaHudFrame.sanitizeTerminalControl("\u001B]52;c;UNTERM")).doesNotContain("UNTERM");
    }

    @Test
    public void linearTimeOnRepeatedOscPrefixes() {
        // assert-justified: guards against O(n^2) ReDoS regression on unterminated OSC floods
        String flood = "\u001B]".repeat(4000);
        long startNs = System.nanoTime();
        String sanitized = AaaSubsystemSlaHudFrame.sanitizeTerminalControl(flood);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        assertThat(sanitized).isEmpty();
        assertThat(elapsedMs).isLessThan(150L);
    }

    @Test
    public void enforcesExactUtf8ByteBoundaryAndNegativeZeroNormalization() {
        // assert-justified: checks exact 4096 vs 4097 UTF-8 byte boundary and -0.0 normalization
        String baseWarn = AaaSubsystemSlaHudFrame.formatFrame("", -0.0d, "warn", true);
        assertThat(baseWarn).contains("\"p99_ms\":0.00").contains("\"badge\":\"#F59E0B\"");
        String baseOk = AaaSubsystemSlaHudFrame.formatFrame("", 0.5d, "ok", false);
        int pad = AaaSubsystemSlaHudFrame.MAX_UTF8_BYTES - baseOk.getBytes(StandardCharsets.UTF_8).length;
        String exact = AaaSubsystemSlaHudFrame.formatFrame("A".repeat(pad), 0.5d, "ok", false);
        assertThat(exact).contains("\"badge\":\"#15803D\"");
        assertThat(exact.getBytes(StandardCharsets.UTF_8).length).isEqualTo(AaaSubsystemSlaHudFrame.MAX_UTF8_BYTES);
        assertThatThrownBy(() -> AaaSubsystemSlaHudFrame.formatFrame("A".repeat(pad + 1), 0.5d, "ok", false))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AaaSubsystemSlaHudFrame.formatFrame("\u00E9".repeat(2050), 0.5d, "ok", false))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void lightModeStatusBadgeAndNullHandling() {
        // assert-justified: verifies light mode WCAG AA foreground hexes and null/newline safety
        String frameWarn = AaaSubsystemSlaHudFrame.formatFrame("Recast", 0.42d, "warn", false);
        assertThat(frameWarn).contains("#B45309");
        String frameErr = AaaSubsystemSlaHudFrame.formatFrame("Recast", Double.POSITIVE_INFINITY, "unknown_bad", false);
        assertThat(frameErr).contains("#C4162A").contains("\"status\":\"ERROR\"").contains("\"p99_ms\":-1.00");
        assertThat(AaaSubsystemSlaHudFrame.sanitizeTerminalControl("a\nb\rc")).isEqualTo("a bc");
        assertThat(AaaSubsystemSlaHudFrame.sanitizeTerminalControl(null)).isEmpty();
    }
}
