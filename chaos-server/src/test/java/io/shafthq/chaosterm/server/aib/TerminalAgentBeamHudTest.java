// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server.aib;

import io.shafthq.chaosterm.server.aib.TerminalAgentBeamHud.Frame;
import io.shafthq.chaosterm.server.aib.TerminalAgentBeamHud.ThinkingOrb;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

// assert-justified: replacing deprecated org.testng.Assert with AssertJ Assertions for TestNG 7.13.0 -Werror
public class TerminalAgentBeamHudTest {

  private static final int LEGACY_BLUE_RGB = (0x005 << 12) | 0x596;

  @Test
  public void rendersFixedWidthTrueColorForNineOrbs() {
    Assertions.assertThat(ThinkingOrb.values()).hasSize(9);
    for (ThinkingOrb orb : ThinkingOrb.values()) {
      Frame f = TerminalAgentBeamHud.renderFrame(60, 5, true, true, false, orb, 0.42, "MIT");
      Assertions.assertThat(f.ansi().replaceAll("\\u001B\\[[0-9;]*m", "")).hasSize(60);
      Assertions.assertThat(f.fps()).isEqualTo(30);
      Assertions.assertThat(f.canary()).isFalse();
      Assertions.assertThat(f.ansi()).contains("\u001B[38;2;");
      Assertions.assertThat(f.ansi().getBytes(StandardCharsets.UTF_8).length)
          .isLessThanOrEqualTo(TerminalAgentBeamHud.MAX_HUD_BYTES);
    }

    // At width=24, orb color must never bleed onto the meter 'CTX' prefix.
    Frame narrow = TerminalAgentBeamHud.renderFrame(24, 0, true, true, false, ThinkingOrb.STREAMING, 0.95, "MIT");
    Assertions.assertThat(narrow.ansi().replaceAll("\\u001B\\[[0-9;]*m", "")).hasSize(24);
    Assertions.assertThat(narrow.ansi()).contains("\u001B[0m\u001B[38;2;255;59;77mCTX");
  }

  @Test
  public void pausesAtZeroFpsWhenInactiveOffscreenOrReducedMotion() {
    Assertions.assertThat(
            TerminalAgentBeamHud.renderFrame(48, 7, false, true, false, ThinkingOrb.THINKING, 0.3, "MIT").fps())
        .isZero();
    Assertions.assertThat(
            TerminalAgentBeamHud.renderFrame(48, 7, true, false, false, ThinkingOrb.READING, 0.3, "MIT").fps())
        .isZero();
    Frame r = TerminalAgentBeamHud.renderFrame(48, 7, true, true, true, ThinkingOrb.STREAMING, 0.3, "MIT");
    Assertions.assertThat(r.fps()).isZero();
    Assertions.assertThat(r.offset()).isZero();
  }

  @Test
  public void triggersCanaryAtPointNine() {
    Assertions.assertThat(
            TerminalAgentBeamHud.renderFrame(50, 1, true, true, false, ThinkingOrb.TOOL_CALL, 0.89, "Apache-2.0")
                .canary())
        .isFalse();
    Frame h = TerminalAgentBeamHud.renderFrame(
        50, 1, true, true, false, ThinkingOrb.TOOL_CALL, 0.90, "Apache-2.0");
    Assertions.assertThat(h.canary()).isTrue();
    Assertions.assertThat(h.meterHex()).isEqualTo(TerminalAgentBeamHud.MANDATE_RED);
  }

  @Test
  public void blocksAllForbiddenAndBlankLicenses() {
    String[] blocked = {
      null,
      "",
      "   ",
      "libraries.dev-model-1.8",
      "Bencho-Pro",
      "Commons-Clause",
      "CC-BY-NC",
      "cc-by-4.0",
      "CC-BY-SA-4.0"
    };
    for (String lic : blocked) {
      Assertions.assertThatThrownBy(() -> TerminalAgentBeamHud.enforceSpdx(lic))
          .isInstanceOf(SecurityException.class);
    }
  }

  @Test
  public void rejectsLegacyBlueAndMalformedHex() {
    String legacyUpper = String.format(Locale.ROOT, "#%06X", LEGACY_BLUE_RGB);
    String legacyLower = legacyUpper.toLowerCase(Locale.ROOT);
    String[] badColors = {null, "", "2F7DFF", "#FFF", "#ZZZZZZ", legacyUpper, legacyLower};
    for (String bad : badColors) {
      Assertions.assertThatThrownBy(() -> TerminalAgentBeamHud.assertAllowedHex(bad))
          .isInstanceOf(IllegalArgumentException.class);
    }
    TerminalAgentBeamHud.assertAllowedHex(TerminalAgentBeamHud.MANDATE_BLUE);
  }

  @Test
  public void enforcesDomainBoundsOnWidthOrbAndRatio() {
    Assertions.assertThatThrownBy(
            () -> TerminalAgentBeamHud.renderFrame(48, 0, true, true, false, null, 0.2, "MIT"))
        .isInstanceOf(IllegalArgumentException.class);
    for (double badRatio : new double[] {Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY}) {
      Assertions.assertThatThrownBy(
              () -> TerminalAgentBeamHud.renderFrame(48, 0, true, true, false, ThinkingOrb.IDLE, badRatio, "MIT"))
          .isInstanceOf(IllegalArgumentException.class);
    }
    for (int badWidth : new int[] {Integer.MIN_VALUE, -1, 0, 23, 241, Integer.MAX_VALUE}) {
      Assertions.assertThatThrownBy(
              () -> TerminalAgentBeamHud.renderFrame(badWidth, 0, true, true, false, ThinkingOrb.IDLE, 0.2, "MIT"))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }
}
