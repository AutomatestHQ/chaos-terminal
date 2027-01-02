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

import io.shafthq.chaosterm.server.ModelLifecycleAndEvalDeltaFrame.CostTier;
import io.shafthq.chaosterm.server.ModelLifecycleAndEvalDeltaFrame.LifecycleStage;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.testng.annotations.Test;

/** Standalone and TestNG tests for {@link ModelLifecycleAndEvalDeltaFrame}. */
// assert-justified: verifies ANSI/OSC-52 stripping, banned hex, VRAM/budget/finite bounds, and live source wiring
public final class ModelLifecycleAndEvalDeltaFrameTest {

  private static void assertTrue(boolean condition, String message) {
    if (!condition) {
      throw new AssertionError(message);
    }
  }

  @Test
  public void testStripAnsiAndOsc52Linear() {
    // assert-justified: checks CSI, OSC-52 (BEL and ST), and U+2014 em-dash removal
    String raw = "\u001B[31mOK\u001B[0m \u001B]52;c;c2VjcmV0\u0007 DONE\u001B]0;title\u001B\\\u2014!";
    String clean = ModelLifecycleAndEvalDeltaFrame.stripAnsiAndOsc52(raw);
    assertTrue("OK  DONE!".equals(clean), "Unexpected stripped output: " + clean);
  }

  @Test
  public void testStripC1AndDelAndUnknownEsc() {
    // assert-justified: checks C1 CSI (0x9B), C1 OSC (0x9D with 0x9C/BEL/ST), DEL, C0 controls, unknown 2-byte ESC, lone trailing ESC
    String raw =
        "A\u009B31mB\u009D52;c;secret\u009CC\u009D0;title\u0007D\u009D0;st\u001B\\E\u007FF\u0001G\u001B7\u001BXsos\u001B\\H\u001B";
    String clean = ModelLifecycleAndEvalDeltaFrame.stripAnsiAndOsc52(raw);
    assertTrue("ABCDEFGH".equals(clean), "Unexpected C1/DEL stripped output: " + clean);
  }

  @Test
  public void testRejectBannedLegacyHex() {
    // assert-justified: verifies #005596 rejection (case-insensitive via Locale.ROOT) and strict #RRGGBB enforcement
    String[] rejected = {
      "#005596",
      "#3C8527\",\"evil\":true",
      "#GGGGGG",
      "3C8527",
      "#FFF",
      "#3C8527FF",
      ""
    };
    for (String bad : rejected) {
      boolean threw = false;
      try {
        ModelLifecycleAndEvalDeltaFrame.validatePaletteToken(bad);
      } catch (IllegalArgumentException expected) {
        threw = true;
      }
      assertTrue(threw, "Expected invalid/banned hex token to be rejected: " + bad);
    }
    assertTrue(
        "#3C8527".equals(ModelLifecycleAndEvalDeltaFrame.validatePaletteToken(" #3c8527 ")),
        "Valid hex must normalize to uppercase");
  }

  @Test
  public void testBuildValidHudFrameJson() {
    // assert-justified: checks frame byte budget, sigwinch false, sanitization, and stage field
    byte[] bytes =
        ModelLifecycleAndEvalDeltaFrame.buildHudFrameJson(
            "\u001B[32madapter-v1\u001B[0m\u2014\u001B]52;c;YWJj\u0007",
            LifecycleStage.BENCHMARKED,
            CostTier.GPU,
            ModelLifecycleAndEvalDeltaFrame.TOKEN_ACCENT,
            4200,
            3.5,
            10.0,
            0.125);
    assertTrue(bytes.length <= ModelLifecycleAndEvalDeltaFrame.MAX_FRAME_BYTES, "Frame too big");
    String json = new String(bytes, StandardCharsets.UTF_8);
    assertTrue(json.contains("\"sigwinch\":false"), "Missing sigwinch false flag");
    assertTrue(json.contains("\"label\":\"adapter-v1\""), "Missing sanitized label: " + json);
    assertTrue(json.contains("\"stage\":\"BENCHMARKED\""), "Missing stage");
    assertTrue(!json.contains("\u2014"), "Em-dash forbidden");
  }

  @Test
  public void testRejectVramAndBudgetAndNonFiniteViolations() {
    // assert-justified: rejects VRAM overflow, credit overflow, and NaN/Infinity evalDelta
    boolean vramThrew = false;
    try {
      ModelLifecycleAndEvalDeltaFrame.buildHudFrameJson(
          "over", LifecycleStage.TRAINED, CostTier.GPU, "#C4162A", 5000, 1.0, 10.0, 0.0);
    } catch (IllegalArgumentException expected) {
      vramThrew = true;
    }
    assertTrue(vramThrew, "Expected VRAM overflow rejection");

    boolean budgetThrew = false;
    try {
      ModelLifecycleAndEvalDeltaFrame.buildHudFrameJson(
          "over", LifecycleStage.TRAINED, CostTier.LLM, "#C4162A", 1000, 12.0, 10.0, 0.0);
    } catch (IllegalArgumentException expected) {
      budgetThrew = true;
    }
    assertTrue(budgetThrew, "Expected budget overflow rejection");

    for (double bad : new double[] {Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY}) {
      boolean deltaThrew = false;
      try {
        ModelLifecycleAndEvalDeltaFrame.buildHudFrameJson(
            "bad-delta", LifecycleStage.TRAINED, CostTier.GPU, "#C4162A", 1000, 1.0, 10.0, bad);
      } catch (IllegalArgumentException expected) {
        deltaThrew = true;
      }
      assertTrue(deltaThrew, "Expected non-finite evalDelta rejection: " + bad);
    }
  }

  @Test
  public void testLiveSourceReadModelLifecycleFrameJson() {
    // assert-justified: verifies CompanionHudLiveSource live-wires valid JSON and rejects banned hex/VRAM
    assertTrue(
        CompanionHudLiveSource.readModelLifecycleFrameJson(Map.of()) == null,
        "Unset env must return null");

    String validJson =
        "{\"label\":\"adapter-v2\",\"stage\":\"ACTIVE\",\"costTier\":\"GPU\","
            + "\"accentHex\":\"#3C8527\",\"vramUsedMib\":3200,"
            + "\"spentCredits\":2.5,\"budgetCredits\":10.0,\"evalDelta\":0.075}";
    String frame =
        CompanionHudLiveSource.readModelLifecycleFrameJson(
            Map.of(CompanionHudLiveSource.ENV_MODEL_LIFECYCLE_JSON, validJson));
    assertTrue(frame != null, "Expected valid frame JSON from live source");
    assertTrue(frame.contains("\"stage\":\"ACTIVE\""), "Missing ACTIVE stage: " + frame);
    assertTrue(frame.contains("\"sigwinch\":false"), "Missing sigwinch false: " + frame);
    assertTrue(frame.contains("\"vramUsedMib\":3200"), "Missing vramUsedMib: " + frame);

    String bannedHexJson =
        "{\"label\":\"bad-hex\",\"stage\":\"ACTIVE\",\"costTier\":\"GPU\","
            + "\"accentHex\":\"#005596\",\"vramUsedMib\":1000,"
            + "\"spentCredits\":1.0,\"budgetCredits\":10.0,\"evalDelta\":0.0}";
    assertTrue(
        CompanionHudLiveSource.readModelLifecycleFrameJson(
                Map.of(CompanionHudLiveSource.ENV_MODEL_LIFECYCLE_JSON, bannedHexJson))
            == null,
        "Banned #005596 must return null");

    String overVramJson =
        "{\"label\":\"over-vram\",\"stage\":\"ACTIVE\",\"costTier\":\"GPU\","
            + "\"accentHex\":\"#3C8527\",\"vramUsedMib\":5000,"
            + "\"spentCredits\":1.0,\"budgetCredits\":10.0,\"evalDelta\":0.0}";
    assertTrue(
        CompanionHudLiveSource.readModelLifecycleFrameJson(
                Map.of(CompanionHudLiveSource.ENV_MODEL_LIFECYCLE_JSON, overVramJson))
            == null,
        "Over-budget VRAM must return null");
  }

  @Test
  public void testLiveSourceNestedCompanionStatusFile() throws Exception {
    // assert-justified: verifies nested model_lifecycle object parsing from bounded companion status file
    Path tmpDir = Files.createTempDirectory("ml-hud-test-");
    Path statusFile = tmpDir.resolve("companion-status.json");
    try {
      String payload =
          "{\"model_lifecycle\":{\"label\":\"file-adapter\",\"stage\":\"WORKER_WARM\",\"costTier\":\"GPU\","
              + "\"accentHex\":\"#3C8527\",\"vramUsedMib\":2048,"
              + "\"spentCredits\":1.25,\"budgetCredits\":5.0,\"evalDelta\":0.05}}";
      Files.writeString(statusFile, payload, StandardCharsets.UTF_8);
      String frame =
          CompanionHudLiveSource.readModelLifecycleFrameJson(
              Map.of(
                  CompanionHudLiveSource.ENV_STATUS_ROOT, tmpDir.toString(),
                  CompanionHudLiveSource.ENV_STATUS_FILE, statusFile.toString()));
      assertTrue(frame != null, "Expected frame from nested model_lifecycle status file");
      assertTrue(frame.contains("\"label\":\"file-adapter\""), "Missing label: " + frame);
      assertTrue(frame.contains("\"stage\":\"WORKER_WARM\""), "Missing stage: " + frame);
      assertTrue(frame.contains("\"sigwinch\":false"), "Missing sigwinch false: " + frame);
    } finally {
      Files.deleteIfExists(statusFile);
      Files.deleteIfExists(tmpDir);
    }
  }

  public static void runAllAssertions() throws Exception {
    ModelLifecycleAndEvalDeltaFrameTest test = new ModelLifecycleAndEvalDeltaFrameTest();
    test.testStripAnsiAndOsc52Linear();
    test.testStripC1AndDelAndUnknownEsc();
    test.testRejectBannedLegacyHex();
    test.testBuildValidHudFrameJson();
    test.testRejectVramAndBudgetAndNonFiniteViolations();
    test.testLiveSourceReadModelLifecycleFrameJson();
    test.testLiveSourceNestedCompanionStatusFile();
  }

  public static void main(String[] args) throws Exception {
    runAllAssertions();
    System.out.println("PASS ModelLifecycleAndEvalDeltaFrameTest (7/7 tests)");
  }
}
