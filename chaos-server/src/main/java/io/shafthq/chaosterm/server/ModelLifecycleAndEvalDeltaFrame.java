/*
 * Copyright 2026 AutomatestHQ / ChaosTerminal
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Clean-room immutable HUD frame model for 8-state adapter lifecycle tracking,
 * ANSI/OSC-52 sanitization, Caliber v2.1 palette enforcement, and VRAM/budget
 * safety checks.
 */
public final class ModelLifecycleAndEvalDeltaFrame {

  /** Canonical 8-state lifecycle progression. */
  public enum LifecycleStage {
    PREPARED,
    TRAINED,
    RELOAD_VERIFIED,
    DEPLOYMENT_READY,
    WORKER_WARM,
    BENCHMARKED,
    ACTIVE,
    APPLICATION_CONNECTED
  }

  /** Four-tier execution cost classification. */
  public enum CostTier {
    FREE,
    COMPUTE,
    LLM,
    GPU
  }

  public static final int MAX_FRAME_BYTES = 49_152;
  public static final int MAX_VRAM_MIB = 4740;
  public static final String TOKEN_BG = "#0F172A";
  public static final String TOKEN_PRIMARY = "#00335C";
  public static final String TOKEN_ACCENT = "#C4162A";
  public static final String TOKEN_OK = "#3C8527";
  private static final String BANNED_LEGACY_HEX = "#005596";
  private static final Pattern STRICT_HEX_COLOR = Pattern.compile("^#[0-9A-F]{6}$");

  private ModelLifecycleAndEvalDeltaFrame() {}

  /**
   * Strips ANSI CSI sequences, OSC-52/OSC clipboard control sequences, 8-bit C1 controls
   * (including C1 CSI 0x9B and C1 OSC 0x9D), unknown 2-byte ESC sequences, DEL, C0 controls,
   * and U+2014 em-dashes in a single linear O(n) pass.
   */
  public static String stripAnsiAndOsc52(String input) {
    Objects.requireNonNull(input, "input");
    int len = input.length();
    StringBuilder out = new StringBuilder(len);
    int i = 0;
    while (i < len) {
      char ch = input.charAt(i);
      if (ch == '\u001B') {
        if (i + 1 >= len) {
          i++;
          continue;
        }
        char next = input.charAt(i + 1);
        if (next == '[') {
          i += 2;
          while (i < len) {
            char c = input.charAt(i++);
            if (c >= 0x40 && c <= 0x7e) {
              break;
            }
          }
          continue;
        }
        if (next == ']') {
          i += 2;
          while (i < len) {
            char c = input.charAt(i++);
            if (c == '\u0007' || c == '\u009C') {
              break;
            }
            if (c == '\u001B' && i < len && input.charAt(i) == '\\') {
              i++;
              break;
            }
          }
          continue;
        }
        i += 2;
        continue;
      }
      if (ch == '\u009B') {
        i++;
        while (i < len) {
          char c = input.charAt(i++);
          if (c >= 0x40 && c <= 0x7e) {
            break;
          }
        }
        continue;
      }
      if (ch == '\u009D') {
        i++;
        while (i < len) {
          char c = input.charAt(i++);
          if (c == '\u0007' || c == '\u009C') {
            break;
          }
          if (c == '\u001B' && i < len && input.charAt(i) == '\\') {
            i++;
            break;
          }
        }
        continue;
      }
      if (ch >= 0x20 && ch != 0x7F && (ch < 0x80 || ch > 0x9F) && ch != '\u2014') {
        out.append(ch);
      }
      i++;
    }
    return out.toString();
  }

  /** Validates strict #RRGGBB hex tokens and rejects the banned legacy hex from Caliber v2.1 frames. */
  public static String validatePaletteToken(String hex) {
    Objects.requireNonNull(hex, "hex");
    String normalized = hex.trim().toUpperCase(Locale.ROOT);
    if (!STRICT_HEX_COLOR.matcher(normalized).matches()) {
      throw new IllegalArgumentException("Invalid hex color token: " + hex);
    }
    if (BANNED_LEGACY_HEX.equals(normalized)) {
      throw new IllegalArgumentException("Banned legacy color token rejected: " + hex);
    }
    return normalized;
  }

  /**
   * Builds a SIGWINCH-free UTF-8 JSON HUD frame capped at 48 KiB while
   * enforcing VRAM and credit budget ceilings.
   */
  public static byte[] buildHudFrameJson(
      String label,
      LifecycleStage stage,
      CostTier costTier,
      String accentHex,
      int vramUsedMib,
      double spentCredits,
      double budgetCredits,
      double evalDelta) {
    Objects.requireNonNull(label, "label");
    Objects.requireNonNull(stage, "stage");
    Objects.requireNonNull(costTier, "costTier");
    String validatedHex = validatePaletteToken(accentHex);
    if (vramUsedMib < 0 || vramUsedMib > MAX_VRAM_MIB) {
      throw new IllegalArgumentException("vramUsedMib out of bounds: " + vramUsedMib);
    }
    if (!Double.isFinite(spentCredits)
        || !Double.isFinite(budgetCredits)
        || spentCredits < 0.0
        || spentCredits > budgetCredits) {
      throw new IllegalArgumentException("credit budget exceeded");
    }
    if (!Double.isFinite(evalDelta)) {
      throw new IllegalArgumentException("evalDelta must be finite: " + evalDelta);
    }
    String cleanLabel = escapeJson(stripAnsiAndOsc52(label));
    String json =
        "{"
            + "\"label\":\""
            + cleanLabel
            + "\","
            + "\"stage\":\""
            + stage.name()
            + "\","
            + "\"costTier\":\""
            + costTier.name()
            + "\","
            + "\"accent\":\""
            + escapeJson(validatedHex)
            + "\","
            + "\"bg\":\""
            + TOKEN_BG
            + "\","
            + "\"primary\":\""
            + TOKEN_PRIMARY
            + "\","
            + "\"ok\":\""
            + TOKEN_OK
            + "\","
            + "\"vramUsedMib\":"
            + vramUsedMib
            + ","
            + "\"spentCredits\":"
            + spentCredits
            + ","
            + "\"budgetCredits\":"
            + budgetCredits
            + ","
            + "\"evalDelta\":"
            + evalDelta
            + ","
            + "\"sigwinch\":false"
            + "}";
    byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
    if (bytes.length > MAX_FRAME_BYTES) {
      throw new IllegalArgumentException("HUD frame exceeds 48 KiB limit: " + bytes.length);
    }
    return bytes;
  }

  private static String escapeJson(String value) {
    StringBuilder sb = new StringBuilder(value.length());
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c == '"' || c == '\\') {
        sb.append('\\').append(c);
      } else if (c == '\n') {
        sb.append("\\n");
      } else if (c == '\r') {
        sb.append("\\r");
      } else if (c == '\t') {
        sb.append("\\t");
      } else if (c >= 0x20) {
        sb.append(c);
      }
    }
    return sb.toString();
  }
}
