package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Map;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class ChaosTerminalVersionTest {
  @Test
  public void fiveTierResolutionAndShaParity() throws Exception {
    Assertions.assertThat(ChaosTerminalVersion.isValidVersion("4.20261227.0")).isTrue();
    Assertions.assertThat(ChaosTerminalVersion.isValidVersion("v4.20261227.12")).isTrue();
    Assertions.assertThat(ChaosTerminalVersion.isValidVersion("4.3.5")).isTrue();
    Assertions.assertThat(ChaosTerminalVersion.isValidVersion("not-a-version")).isFalse();
    Assertions.assertThat(ChaosTerminalVersion.isValidVersion("4.20261399.0")).isFalse();
    Assertions.assertThat(ChaosTerminalVersion.isValidVersion("4.20261227.01")).isFalse();
    Assertions.assertThat(ChaosTerminalVersion.isValidVersion("vv4.20261227.0")).isFalse();
    Assertions.assertThat(ChaosTerminalVersion.isValidVersion("184467440742.20260101.0")).isFalse();
    Assertions.assertThat(ChaosTerminalVersion.isValidVersion("184467440738.20260101.0")).isFalse();

    Assertions.assertThat(ChaosTerminalVersion.resolveVersion(
            Collections.singletonMap(ChaosTerminalVersion.ENV_DERIVED_VERSION, "v4.20261227.3"),
            null,
            "4.3.5")).isEqualTo("4.20261227.3");

    Path meta = Files.createTempFile("ct-release-meta", ".json");
    try {
      Files.writeString(
          meta,
          "{\"version\":\"4.20261227.7\",\"android_version_code\":400360007}\n",
          StandardCharsets.UTF_8);
      Assertions.assertThat(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), meta, "4.3.5")).isEqualTo("4.20261227.7");
      Assertions.assertThat(ChaosTerminalVersion.resolveVersion(
              Collections.singletonMap(ChaosTerminalVersion.ENV_RELEASE_META_PATH, meta.toString()),
              null,
              "4.3.5")).isEqualTo("4.20261227.7");

      // Env derived version takes precedence over release meta path
      Assertions.assertThat(ChaosTerminalVersion.resolveVersion(
              Map.of(
                  ChaosTerminalVersion.ENV_DERIVED_VERSION, "4.20261227.9",
                  ChaosTerminalVersion.ENV_RELEASE_META_PATH, meta.toString()),
              meta,
              "4.3.5")).isEqualTo("4.20261227.9");
    } finally {
      Files.deleteIfExists(meta);
    }

    Assertions.assertThat(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), null, "4.3.5")).isEqualTo("4.3.5");
    Assertions.assertThat(ChaosTerminalVersion.isUpToDateWithReleaseTarget("e306868f1bd7c753", "e306868")).isTrue();
    Assertions.assertThat(ChaosTerminalVersion.isUpToDateWithReleaseTarget("e306868f1bd7c753", "deadbeef")).isFalse();
    Assertions.assertThat(ChaosTerminalVersion.isUpToDateWithReleaseTarget("short", "short")).isFalse();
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
      Assertions.assertThat(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), tampered, "4.3.5")).isEqualTo("4.3.5");

      // Missing android_version_code or leading 'v' inside RELEASE_META.json must fall back
      Files.writeString(tampered, "{\"version\":\"4.20261227.7\"}\n", StandardCharsets.UTF_8);
      Assertions.assertThat(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), tampered, "4.3.5")).isEqualTo("4.3.5");
      Files.writeString(
          tampered,
          "{\"version\":\"v4.20261227.7\",\"android_version_code\":400360007}\n",
          StandardCharsets.UTF_8);
      Assertions.assertThat(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), tampered, "4.3.5")).isEqualTo("4.3.5");

      Files.writeString(
          oversized,
          "{\"version\":\"4.20261227.7\",\"pad\":\"" + "a".repeat(70_000) + "\"}\n",
          StandardCharsets.UTF_8);
      Assertions.assertThat(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), oversized, "4.3.5")).isEqualTo("4.3.5");

      Files.writeString(
          good,
          "{\"version\":\"4.20261227.7\",\"android_version_code\":400360007}\n",
          StandardCharsets.UTF_8);
      try {
        Files.createSymbolicLink(sym, good);
        Assertions.assertThat(ChaosTerminalVersion.resolveVersion(Collections.emptyMap(), sym, "4.3.5")).isEqualTo("4.3.5");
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
    Assertions.assertThat(ChaosTerminalVersion.versionToAndroidCode("4.20261227.0")).isEqualTo(400_360_000);
    Assertions.assertThat(ChaosTerminalVersion.androidCodeToVersion(400_360_000)).isEqualTo("4.20261227.0");
    Assertions.assertThat(ChaosTerminalVersion.versionToAndroidCode("4.20261227.42")).isEqualTo(400_360_042);
    Assertions.assertThat(ChaosTerminalVersion.androidCodeToVersion(400_360_042)).isEqualTo("4.20261227.42");
    Assertions.assertThat(ChaosTerminalVersion.versionToAndroidCode("4.20260101.0")).isEqualTo(400_000_000);
    Assertions.assertThat(ChaosTerminalVersion.androidCodeToVersion(400_000_000)).isEqualTo("4.20260101.0");
    Assertions.assertThat(ChaosTerminalVersion.versionToAndroidCode("4.20270101.999")).isEqualTo(400_365_999);
    Assertions.assertThat(ChaosTerminalVersion.androidCodeToVersion(400_365_999)).isEqualTo("4.20270101.999");

    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ChaosTerminalVersion.versionToAndroidCode("0.20261227.0")).actual();
    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ChaosTerminalVersion.versionToAndroidCode("4.20261399.0")).actual();
    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ChaosTerminalVersion.versionToAndroidCode("4.20261227.1000")).actual();
    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ChaosTerminalVersion.versionToAndroidCode("4.20251231.0")).actual();
    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ChaosTerminalVersion.versionToAndroidCode("184467440742.20260101.0")).actual();
    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ChaosTerminalVersion.versionToAndroidCode("184467440738.20260101.0")).actual();
    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ChaosTerminalVersion.androidCodeToVersion(0)).actual();
    Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ChaosTerminalVersion.androidCodeToVersion(99_999_999)).actual();
  }
}
