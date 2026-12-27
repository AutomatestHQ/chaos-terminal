package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class ChaosTerminalVersionTest {
  @Test
  public void fiveTierResolutionAndShaParity() throws Exception {
    Assert.assertTrue(ChaosTerminalVersion.isValidVersion("4.20261227.0"));
    Assert.assertTrue(ChaosTerminalVersion.isValidVersion("v4.20261227.12"));
    Assert.assertTrue(ChaosTerminalVersion.isValidVersion("4.3.5"));
    Assert.assertFalse(ChaosTerminalVersion.isValidVersion("not-a-version"));

    Assert.assertEquals(
        ChaosTerminalVersion.resolveVersion(Map.of(ChaosTerminalVersion.ENV_DERIVED_VERSION, "v4.20261227.3"), null, "4.3.5"),
        "4.20261227.3");

    Path meta = Files.createTempFile("ct-release-meta", ".json");
    Files.writeString(meta, "{\"version\":\"4.20261227.7\",\"android_version_code\":400360007}\n", StandardCharsets.UTF_8);
    Assert.assertEquals(ChaosTerminalVersion.resolveVersion(Map.of(), meta, "4.3.5"), "4.20261227.7");
    Assert.assertEquals(
        ChaosTerminalVersion.resolveVersion(Map.of(ChaosTerminalVersion.ENV_RELEASE_META_PATH, meta.toString()), null, "4.3.5"),
        "4.20261227.7");
    Files.deleteIfExists(meta);

    Assert.assertTrue(ChaosTerminalVersion.isValidVersion(ChaosTerminalVersion.resolveVersion(Map.of(), null, "4.3.5")));
    Assert.assertTrue(ChaosTerminalVersion.isUpToDateWithReleaseTarget("e306868f1bd7c753", "e306868"));
    Assert.assertFalse(ChaosTerminalVersion.isUpToDateWithReleaseTarget("e306868f1bd7c753", "deadbeef"));
  }
}
