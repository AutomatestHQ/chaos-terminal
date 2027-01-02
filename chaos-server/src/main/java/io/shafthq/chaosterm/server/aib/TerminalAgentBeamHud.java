// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server.aib;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** SIGWINCH-free fixed-width ANSI TrueColor HUD with 0.90 canary and SPDX firewall. */
public final class TerminalAgentBeamHud {
  public static final String MANDATE_RED = "#FF3B4D";
  public static final String MANDATE_CRIMSON = "#C8192E";
  public static final String MANDATE_BLUE = "#2F7DFF";
  public static final String MANDATE_CYAN = "#61D4FF";
  public static final double CANARY_THRESHOLD = 0.90;
  public static final int MAX_HUD_BYTES = 16_384;
  public static final int MAX_MTLS_FRAME_BYTES = 49_152;
  public static final int MIN_WIDTH = 24;
  public static final int MAX_WIDTH = 240;

  private static final int LEGACY_BLUE_RGB = (0x005 << 12) | 0x596;
  private static final Pattern STRICT_HEX = Pattern.compile("^#[0-9A-Fa-f]{6}$");
  private static final String RST = "\u001B[0m";
  private static final Set<String> BANNED = Set.of(
      "libraries.dev-model-1.8",
      "bencho-pro",
      "commons-clause",
      "cc-by-nc",
      "cc-by-4.0",
      "cc-by-sa-4.0");

  public enum ThinkingOrb {
    IDLE("o", MANDATE_CYAN),
    THINKING("*", MANDATE_BLUE),
    SEARCHING("?", MANDATE_CYAN),
    READING("=", MANDATE_BLUE),
    WRITING(">", MANDATE_CYAN),
    TOOL_CALL("#", MANDATE_BLUE),
    STREAMING("~", MANDATE_CYAN),
    APPROVAL("!", MANDATE_RED),
    ERROR("X", MANDATE_CRIMSON);

    public final String glyph;
    public final String hex;

    ThinkingOrb(String glyph, String hex) {
      this.glyph = glyph;
      this.hex = hex;
    }
  }

  public record Frame(String ansi, int width, int fps, int offset, boolean canary, String meterHex) {}

  private TerminalAgentBeamHud() {}

  public static Frame renderFrame(
      int width,
      int step,
      boolean active,
      boolean visible,
      boolean reducedMotion,
      ThinkingOrb orb,
      double usedRatio,
      String license) {
    enforceSpdx(license);
    if (orb == null) {
      throw new IllegalArgumentException("orb must not be null");
    }
    if (!Double.isFinite(usedRatio)) {
      throw new IllegalArgumentException("usedRatio must be finite");
    }
    if (width < MIN_WIDTH || width > MAX_WIDTH) {
      throw new IllegalArgumentException("width must be in [24, 240]");
    }
    double r = Math.max(0.0, Math.min(1.0, usedRatio));
    boolean canary = r >= CANARY_THRESHOLD;
    boolean anim = active && visible && !reducedMotion;
    int fps = anim ? 30 : 0;
    int inner = width - 2;
    int off = anim ? Math.floorMod(step, inner) : 0;
    String mHex = canary ? MANDATE_RED : (r >= 0.75 ? MANDATE_CRIMSON : MANDATE_CYAN);
    String bHex = orb == ThinkingOrb.ERROR
        ? MANDATE_CRIMSON
        : (orb == ThinkingOrb.APPROVAL || canary ? MANDATE_RED : MANDATE_BLUE);
    String badge = "[" + orb.glyph + " " + orb.name() + "] ";
    String meter = String.format(Locale.ROOT, "CTX %3d%%%s", Math.round(r * 100.0), canary ? "!" : " ");
    int maxBadge = Math.max(0, inner - meter.length());
    int fill = Math.max(0, inner - badge.length() - meter.length());
    StringBuilder p = new StringBuilder(badge).append("-".repeat(fill));
    if (p.length() + meter.length() > inner) {
      p.setLength(maxBadge);
    }
    p.append(meter);
    while (p.length() < inner) {
      p.append(' ');
    }
    int split = Math.min(badge.length(), maxBadge);
    String line = fg(bHex) + "|" + RST + fg(orb.hex) + p.substring(0, split) + RST
        + fg(mHex) + p.substring(split) + RST + fg(bHex) + "|" + RST;
    int byteLen = line.getBytes(StandardCharsets.UTF_8).length;
    if (byteLen > MAX_HUD_BYTES || byteLen > MAX_MTLS_FRAME_BYTES) {
      throw new IllegalStateException("HUD_FRAME_BUDGET_EXCEEDED:" + byteLen);
    }
    return new Frame(line, width, fps, off, canary, mHex);
  }

  public static void enforceSpdx(String lic) {
    String n = lic == null ? "" : lic.trim().toLowerCase(Locale.ROOT);
    if (n.isEmpty() || BANNED.stream().anyMatch(n::contains)) {
      throw new SecurityException("FORBIDDEN_LICENSE: " + lic);
    }
  }

  public static void assertAllowedHex(String hex) {
    if (hex == null) {
      throw new IllegalArgumentException("FORBIDDEN_COLOR");
    }
    String norm = hex.trim();
    if (!STRICT_HEX.matcher(norm).matches()) {
      throw new IllegalArgumentException("INVALID_HEX_COLOR: " + hex);
    }
    if (Integer.parseInt(norm.substring(1), 16) == LEGACY_BLUE_RGB) {
      throw new IllegalArgumentException("FORBIDDEN_COLOR");
    }
  }

  private static String fg(String hex) {
    assertAllowedHex(hex);
    String c = hex.trim().substring(1);
    return "\u001B[38;2;" + Integer.parseInt(c.substring(0, 2), 16) + ";"
        + Integer.parseInt(c.substring(2, 4), 16) + ";"
        + Integer.parseInt(c.substring(4, 6), 16) + "m";
  }
}
