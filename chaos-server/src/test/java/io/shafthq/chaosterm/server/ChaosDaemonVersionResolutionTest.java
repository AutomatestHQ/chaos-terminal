package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.ChaosTerminalVersion;
import io.shafthq.chaosterm.core.StrictJson;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class ChaosDaemonVersionResolutionTest {

    @Test
    public void cliVersionAndDoctorHonorInjectedDerivedEnvAndReleaseMeta() throws Exception {
        ByteArrayOutputStream verOut = new ByteArrayOutputStream();
        int verCode = ChaosDaemonMain.executeCli(
                new String[]{"--version"},
                Map.of(ChaosTerminalVersion.ENV_DERIVED_VERSION, "v4.20261227.5"),
                new PrintStream(verOut, true, StandardCharsets.UTF_8),
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
        Assertions.assertThat(verCode).isEqualTo(ChaosDaemonMain.EX_OK);
        Assertions.assertThat(verOut.toString(StandardCharsets.UTF_8).trim().startsWith("ChaosTerminal server v4.20261227.5 ")).as("%s", "Unexpected --version output: " + verOut.toString(StandardCharsets.UTF_8)).isTrue();

        Path meta = Files.createTempFile("ct-daemon-release-meta", ".json");
        Path stateDir = Files.createTempDirectory("ct-daemon-state");
        try {
            Files.writeString(
                    meta,
                    "{\"version\":\"4.20261227.8\",\"android_version_code\":400360008}\n",
                    StandardCharsets.UTF_8);
            ByteArrayOutputStream docOut = new ByteArrayOutputStream();
            ChaosDaemonMain.executeCli(
                    new String[]{"--doctor", "--json", "--offline", "--state-dir", stateDir.toString()},
                    Map.of(ChaosTerminalVersion.ENV_RELEASE_META_PATH, meta.toString()),
                    new PrintStream(docOut, true, StandardCharsets.UTF_8),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            Map<String, Object> parsed = StrictJson.parseObject(docOut.toString(StandardCharsets.UTF_8));
            Assertions.assertThat(StrictJson.reqString(parsed, "version")).isEqualTo("4.20261227.8");
        } finally {
            Files.deleteIfExists(meta);
            deleteTree(stateDir);
        }
    }

    @Test
    public void adjacentReleaseMetaResolvesTier3AndStartupBannerUsesCalVer() throws Exception {
        Path rootDir = Files.createTempDirectory("ct-daemon-bin");
        Path binDir = rootDir.resolve("dir with spaces");
        Files.createDirectories(binDir);
        Path envMeta = Files.createTempFile("ct-daemon-env-meta", ".json");
        Path statusDir = Files.createTempDirectory("ct-daemon-status");
        try {
            Path jarFile = binDir.resolve("chaos-terminal-daemon.jar");
            Files.writeString(jarFile, "PK", StandardCharsets.UTF_8);
            Path adjacentMeta = binDir.resolve(ChaosDaemonMain.RELEASE_META_FILENAME);
            Files.writeString(
                    adjacentMeta,
                    "{\"version\":\"4.20261231.11\",\"android_version_code\":400364011}\n",
                    StandardCharsets.UTF_8);
            Files.writeString(
                    envMeta,
                    "{\"version\":\"4.20261231.12\",\"android_version_code\":400364012}\n",
                    StandardCharsets.UTF_8);

            // Handles percent-encoded spaces in both file: and jar:file: URLs.
            URL fileUrl = jarFile.toUri().toURL();
            URL jarUrl = URI.create("jar:" + fileUrl + "!/").toURL();
            Path resolvedFromFile = ChaosDaemonMain.resolveAdjacentReleaseMetaPath(fileUrl);
            Path resolvedFromJar = ChaosDaemonMain.resolveAdjacentReleaseMetaPath(jarUrl);
            Assertions.assertThat(resolvedFromFile).isEqualTo(adjacentMeta);
            Assertions.assertThat(resolvedFromJar).isEqualTo(adjacentMeta);

            // Tier 3 resolves CalVer from RELEASE_META.json adjacent to the JAR.
            String snapshottedTier3 = ChaosTerminalVersion.readReleaseMetaVersion(resolvedFromFile);
            Assertions.assertThat(snapshottedTier3).isEqualTo("4.20261231.11");
            String tier3Version = ChaosDaemonMain.runtimeVersion(Map.of(), snapshottedTier3);
            Assertions.assertThat(tier3Version).isEqualTo("4.20261231.11");
            Assertions.assertThat(ChaosDaemonMain.formatStartupSelfCheckBanner(tier3Version, "0123456789abcdef"))
                    .isEqualTo("[chaos-terminal] ChaosTerminal server v4.20261231.11 startup self-check OK (mTLS 1.3, server SPKI=0123456789abcdef...)");

            // runtime-status.json honors the explicit daemonVersion resolved at boot.
            ChaosDaemonMain.writeRuntimeStatusFileQuietly(
                    statusDir,
                    1_700_000_000_000L,
                    "127.0.0.1",
                    9443,
                    9444,
                    RuntimeDaemonConfig.defaults(),
                    false,
                    0L,
                    "IDLE",
                    List.of(),
                    null,
                    tier3Version);
            Map<String, Object> statusJson = StrictJson.parseObject(
                    Files.readString(statusDir.resolve("runtime-status.json"), StandardCharsets.UTF_8));
            Assertions.assertThat(StrictJson.reqString(statusJson, "version")).isEqualTo("4.20261231.11");

            // Tier 1 and Tier 2 retain precedence over Tier 3.
            Assertions.assertThat(ChaosDaemonMain.runtimeVersion(
                    Map.of(ChaosTerminalVersion.ENV_DERIVED_VERSION, "4.20261231.15"),
                    snapshottedTier3)).isEqualTo("4.20261231.15");
            Assertions.assertThat(ChaosDaemonMain.runtimeVersion(
                    Map.of(ChaosTerminalVersion.ENV_RELEASE_META_PATH, envMeta.toString()),
                    snapshottedTier3)).isEqualTo("4.20261231.12");

            // Malformed Tier-2 path (e.g. NUL byte) falls through cleanly to Tier 3 without throwing.
            Assertions.assertThat(ChaosDaemonMain.runtimeVersion(
                    Map.of(ChaosTerminalVersion.ENV_RELEASE_META_PATH, "bad\u0000meta.json"),
                    snapshottedTier3)).isEqualTo("4.20261231.11");
            Assertions.assertThat(ChaosTerminalVersion.resolveVersion(
                    Map.of(ChaosTerminalVersion.ENV_RELEASE_META_PATH, "bad\u0000meta.json"),
                    resolvedFromFile,
                    ChaosDaemonMain.VERSION)).isEqualTo("4.20261231.11");

            // Post-boot mutation or deletion of RELEASE_META.json does not drift a snapshotted JVM.
            Files.writeString(
                    adjacentMeta,
                    "{\"version\":\"4.20261231.11\",\"android_version_code\":400364999}\n",
                    StandardCharsets.UTF_8);
            Assertions.assertThat(ChaosDaemonMain.runtimeVersion(Map.of(), snapshottedTier3))
                    .isEqualTo("4.20261231.11");
            // Uncached Tier-3 read rejects tampered or missing RELEASE_META.json and falls back to tier 5.
            Assertions.assertThat(ChaosDaemonMain.runtimeVersion(Map.of(), resolvedFromFile))
                    .isEqualTo(ChaosDaemonMain.VERSION);
            Files.deleteIfExists(adjacentMeta);
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(fileUrl)).isNull();
            Assertions.assertThat(ChaosDaemonMain.runtimeVersion(Map.of(), resolvedFromFile))
                    .isEqualTo(ChaosDaemonMain.VERSION);
        } finally {
            Files.deleteIfExists(envMeta);
            deleteTree(statusDir);
            deleteTree(rootDir);
        }
    }

    @Test
    public void adjacentReleaseMetaRejectsSymlinksRemoteUrisWorldWritableDirsAndNonJarCodeSources() throws Exception {
        Path tmpDir = Files.createTempDirectory("ct-daemon-nofollow");
        try {
            Path classesDir = tmpDir.resolve("classes");
            Files.createDirectories(classesDir);
            Files.writeString(
                    tmpDir.resolve(ChaosDaemonMain.RELEASE_META_FILENAME),
                    "{\"version\":\"4.20261231.11\",\"android_version_code\":400364011}\n",
                    StandardCharsets.UTF_8);
            // Directory code sources (e.g. target/classes) must not resolve adjacent RELEASE_META.json.
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(classesDir.toUri().toURL())).isNull();

            Path plainFile = tmpDir.resolve("notes.txt");
            Files.writeString(plainFile, "not a jar", StandardCharsets.UTF_8);
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(plainFile.toUri().toURL())).isNull();
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(URI.create("https://example.invalid/daemon.jar").toURL())).isNull();
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(URI.create("jar:https://example.invalid/daemon.jar!/").toURL())).isNull();
            // Reject UNC/remote authority (2-slash, 4-slash, percent-encoded backslash), query, and fragment before Path.of(URI).
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(URI.create("file://attacker.invalid/share/daemon.jar").toURL())).isNull();
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(URI.create("jar:file://attacker.invalid/share/daemon.jar!/").toURL())).isNull();
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(URI.create("file:////attacker.invalid/share/daemon.jar").toURL())).isNull();
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(URI.create("jar:file:////attacker.invalid/share/daemon.jar!/").toURL())).isNull();
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(URI.create("file:///%5C%5Cattacker.invalid/share/daemon.jar").toURL())).isNull();
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(URI.create("file:///tmp/daemon.jar?v=1").toURL())).isNull();
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(URI.create("file:///tmp/daemon.jar#frag").toURL())).isNull();
            Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(null)).isNull();

            Path realJarDir = tmpDir.resolve("real-bin");
            Files.createDirectories(realJarDir);
            Path realJar = realJarDir.resolve("chaos-terminal-daemon.jar");
            Files.writeString(realJar, "PK", StandardCharsets.UTF_8);
            Path externalMeta = tmpDir.resolve("external-meta.json");
            Files.writeString(
                    externalMeta,
                    "{\"version\":\"4.20261231.11\",\"android_version_code\":400364011}\n",
                    StandardCharsets.UTF_8);

            Path symMeta = realJarDir.resolve(ChaosDaemonMain.RELEASE_META_FILENAME);
            Path symJarDir = tmpDir.resolve("sym-bin");
            Files.createDirectories(symJarDir);
            Path symJar = symJarDir.resolve("chaos-terminal-daemon.jar");
            Path validBinDir = tmpDir.resolve("valid-bin");
            Files.createDirectories(validBinDir);
            Path validJar = validBinDir.resolve("chaos-terminal-daemon.jar");
            Files.writeString(validJar, "PK", StandardCharsets.UTF_8);
            Files.writeString(
                    validBinDir.resolve(ChaosDaemonMain.RELEASE_META_FILENAME),
                    "{\"version\":\"4.20261231.11\",\"android_version_code\":400364011}\n",
                    StandardCharsets.UTF_8);
            Path symParentDir = tmpDir.resolve("sym-parent-bin");
            boolean symlinksCreated = false;
            try {
                Files.createSymbolicLink(symMeta, externalMeta);
                Files.createSymbolicLink(symJar, realJar);
                Files.createSymbolicLink(symParentDir, validBinDir);
                symlinksCreated = true;
            } catch (UnsupportedOperationException | SecurityException | FileSystemException ex) {
                boolean isWindows = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");
                if (!isWindows) {
                    throw ex;
                }
            }
            if (symlinksCreated) {
                // Symlink RELEASE_META.json must be rejected both at path resolution and Tier-3 read (O_NOFOLLOW).
                Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(realJar.toUri().toURL())).isNull();
                Assertions.assertThat(ChaosTerminalVersion.readReleaseMetaVersion(symMeta)).isNull();
                Assertions.assertThat(ChaosDaemonMain.runtimeVersion(Map.of(), symMeta))
                        .isEqualTo(ChaosDaemonMain.VERSION);

                // Symlink JAR code source and symlinked parent directory must both be rejected (NOFOLLOW_LINKS).
                Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(symJar.toUri().toURL())).isNull();
                Assertions.assertThat(
                        ChaosDaemonMain.resolveAdjacentReleaseMetaPath(
                                symParentDir.resolve("chaos-terminal-daemon.jar").toUri().toURL())).isNull();
            }

            // World-writable parent directory, JAR, or RELEASE_META.json must be rejected on POSIX.
            if (tmpDir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Path worldDir = tmpDir.resolve("world-bin");
                Files.createDirectories(worldDir);
                Path worldJar = worldDir.resolve("chaos-terminal-daemon.jar");
                Path worldMeta = worldDir.resolve(ChaosDaemonMain.RELEASE_META_FILENAME);
                Files.writeString(worldJar, "PK", StandardCharsets.UTF_8);
                Files.writeString(
                        worldMeta,
                        "{\"version\":\"4.20261231.11\",\"android_version_code\":400364011}\n",
                        StandardCharsets.UTF_8);
                Files.setPosixFilePermissions(worldDir, PosixFilePermissions.fromString("rwxrwxrwx"));
                Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(worldJar.toUri().toURL())).isNull();

                // Restore directory perms, make JAR world-writable -> still rejected.
                Files.setPosixFilePermissions(worldDir, PosixFilePermissions.fromString("rwx------"));
                Files.setPosixFilePermissions(worldJar, PosixFilePermissions.fromString("rw-rw-rw-"));
                Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(worldJar.toUri().toURL())).isNull();

                // Restore JAR perms, make RELEASE_META.json world-writable -> still rejected.
                Files.setPosixFilePermissions(worldJar, PosixFilePermissions.fromString("rw-------"));
                Files.setPosixFilePermissions(worldMeta, PosixFilePermissions.fromString("rw-rw-rw-"));
                Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(worldJar.toUri().toURL())).isNull();

                // Restore tight 0600 perms -> resolves cleanly.
                Files.setPosixFilePermissions(worldMeta, PosixFilePermissions.fromString("rw-------"));
                Assertions.assertThat(ChaosDaemonMain.resolveAdjacentReleaseMetaPath(worldJar.toUri().toURL()))
                        .isEqualTo(worldMeta);
            }
        } finally {
            deleteTree(tmpDir);
        }
    }

    private static void deleteTree(Path dir) {
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (Exception ignored) {
                        }
                    });
        } catch (Exception ignored) {
        }
    }
}
