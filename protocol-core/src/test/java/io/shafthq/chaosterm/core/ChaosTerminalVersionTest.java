package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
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
    Assert.assertFalse(ChaosTerminalVersion.isValidVersion("4.20261399.0"));
    Assert.assertFalse(ChaosTerminalVersion.isValidVersion("4.20261227.01"));
    Assert.assertFalse(ChaosTerminalVersion.isValidVersion("vv4.20261227.0"));
    Assert.assertFalse(ChaosTerminalVersion.isValidVersion("184467440742.20260101.0"));
    Assert.assertFalse(ChaosTerminalVersion.isValidVersion("184467440738.20260101.0"));

    Assert.assertEquals(
        ChaosTerminalVersion.resolveVersion(
            Collections.singletonMap(ChaosTerminalVersion.ENV_DERIVED_VERSION, "v4.20261227.3"),
            null,
            "4.3.5"),
        "4.20261227.3");

    Path meta = Files.createTempFile("ct-release-meta", ".json");
    try {
      Files.writeString(
          meta,
          "{\"version\":\"4.20261227.7\",\"android_version_code\":400360007}\n",
          StandardCharsets.UTF_8);
      Assert.assertEquals(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), meta, "4.3.5"), "4.20261227.7");
      Assert.assertEquals(
          ChaosTerminalVersion.resolveVersion(
              Collections.singletonMap(ChaosTerminalVersion.ENV_RELEASE_META_PATH, meta.toString()),
              null,
              "4.3.5"),
          "4.20261227.7");

      // Env derived version takes precedence over release meta path
      Assert.assertEquals(
          ChaosTerminalVersion.resolveVersion(
              Map.of(
                  ChaosTerminalVersion.ENV_DERIVED_VERSION, "4.20261227.9",
                  ChaosTerminalVersion.ENV_RELEASE_META_PATH, meta.toString()),
              meta,
              "4.3.5"),
          "4.20261227.9");
    } finally {
      Files.deleteIfExists(meta);
    }

    Assert.assertEquals(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), null, "4.3.5"), "4.3.5");
    Assert.assertTrue(ChaosTerminalVersion.isUpToDateWithReleaseTarget("e306868f1bd7c753", "e306868"));
    Assert.assertFalse(ChaosTerminalVersion.isUpToDateWithReleaseTarget("e306868f1bd7c753", "deadbeef"));
    Assert.assertFalse(ChaosTerminalVersion.isUpToDateWithReleaseTarget("short", "short"));
  }

  @Test
  public void rejectsTamperedMetaAndSymlinks() throws Exception {
    Path tampered = Files.createTempFile("ct-release-meta-bad", ".json");
    Path oversized = Files.createTempFile("ct-release-meta-big", ".json");
    Path good = Files.createTempFile("ct-release-meta-good", ".json");
    Path linkDir = Files.createTempDirectory("ct-release-meta-sym");
    Path sym = linkDir.resolve("link.json");
    try {
      Files.writeString(
          tampered,
          "{\"version\":\"4.20261227.7\",\"android_version_code\":400360999}\n",
          StandardCharsets.UTF_8);
      Assert.assertEquals(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), tampered, "4.3.5"), "4.3.5");

      // Missing android_version_code or leading 'v' inside RELEASE_META.json must fall back
      Files.writeString(tampered, "{\"version\":\"4.20261227.7\"}\n", StandardCharsets.UTF_8);
      Assert.assertEquals(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), tampered, "4.3.5"), "4.3.5");
      Files.writeString(
          tampered,
          "{\"version\":\"v4.20261227.7\",\"android_version_code\":400360007}\n",
          StandardCharsets.UTF_8);
      Assert.assertEquals(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), tampered, "4.3.5"), "4.3.5");

      Files.writeString(
          oversized,
          "{\"version\":\"4.20261227.7\",\"pad\":\"" + "a".repeat(70_000) + "\"}\n",
          StandardCharsets.UTF_8);
      Assert.assertEquals(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), oversized, "4.3.5"), "4.3.5");

      Files.writeString(
          good,
          "{\"version\":\"4.20261227.7\",\"android_version_code\":400360007}\n",
          StandardCharsets.UTF_8);
      try {
        Files.createSymbolicLink(sym, good);
        Assert.assertEquals(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), sym, "4.3.5"), "4.3.5");
      } catch (UnsupportedOperationException | SecurityException | java.io.IOException ignored) {
        // Symlink creation may require elevated privileges on Windows.
      }
    } finally {
      Files.deleteIfExists(sym);
      Files.deleteIfExists(linkDir);
      Files.deleteIfExists(good);
      Files.deleteIfExists(oversized);
      Files.deleteIfExists(tampered);
    }
  }

  @Test
  public void bijectiveAndroidVersionCodeParity() {
    Assert.assertEquals(ChaosTerminalVersion.versionToAndroidCode("4.20261227.0"), 400_360_000);
    Assert.assertEquals(ChaosTerminalVersion.androidCodeToVersion(400_360_000), "4.20261227.0");
    Assert.assertEquals(ChaosTerminalVersion.versionToAndroidCode("4.20261227.42"), 400_360_042);
    Assert.assertEquals(ChaosTerminalVersion.androidCodeToVersion(400_360_042), "4.20261227.42");
    Assert.assertEquals(ChaosTerminalVersion.versionToAndroidCode("4.20260101.0"), 400_000_000);
    Assert.assertEquals(ChaosTerminalVersion.androidCodeToVersion(400_000_000), "4.20260101.0");
    Assert.assertEquals(ChaosTerminalVersion.versionToAndroidCode("4.20270101.999"), 400_365_999);
    Assert.assertEquals(ChaosTerminalVersion.androidCodeToVersion(400_365_999), "4.20270101.999");

    Assert.expectThrows(IllegalArgumentException.class, () -> ChaosTerminalVersion.versionToAndroidCode("0.20261227.0"));
    Assert.expectThrows(IllegalArgumentException.class, () -> ChaosTerminalVersion.versionToAndroidCode("4.20261399.0"));
    Assert.expectThrows(IllegalArgumentException.class, () -> ChaosTerminalVersion.versionToAndroidCode("4.20261227.1000"));
    Assert.expectThrows(IllegalArgumentException.class, () -> ChaosTerminalVersion.versionToAndroidCode("4.20251231.0"));
    Assert.expectThrows(IllegalArgumentException.class, () -> ChaosTerminalVersion.versionToAndroidCode("184467440742.20260101.0"));
    Assert.expectThrows(IllegalArgumentException.class, () -> ChaosTerminalVersion.versionToAndroidCode("184467440738.20260101.0"));
    Assert.expectThrows(IllegalArgumentException.class, () -> ChaosTerminalVersion.androidCodeToVersion(0));
    Assert.expectThrows(IllegalArgumentException.class, () -> ChaosTerminalVersion.androidCodeToVersion(99_999_999));
  }
}
