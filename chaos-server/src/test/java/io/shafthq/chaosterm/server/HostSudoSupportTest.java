package io.shafthq.chaosterm.server;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.testng.Assert;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

/**
 * Verifies {@link HostSudoSupport} fail-closed defaults, OS/candidate detection,
 * {@code allowSudo}-only parity between Java and the generated {@code sudo} shim,
 * dynamic toggle updates, and {@code NoNewPrivs} parsing.
 */
public final class HostSudoSupportTest {

    private static final String STUB_MARKER = "CHAOSTERM_SUDO_STUB_OK";
    private static final Set<PosixFilePermission> PERMS_0600 =
            PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> PERMS_0644 =
            PosixFilePermissions.fromString("rw-r--r--");
    private static final Set<PosixFilePermission> PERMS_0700 =
            PosixFilePermissions.fromString("rwx------");

    @Test
    public void defaultsOffOnAllOsFamiliesAndUnsupportedWithoutCandidate() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-sudo-defaults-");
        try {
            Path stubSudo = createStubSudoBinary(tmp.resolve("bin"));
            Path statusZero = writeText(tmp.resolve("proc-status"), "Name:\tjava\nNoNewPrivs:\t0\n", PERMS_0600);

            HostSudoSupport linux = new HostSudoSupport(tmp.resolve("linux"), "Linux", List.of(stubSudo), statusZero);
            Assert.assertEquals(linux.hostOsFamily(), HostSudoSupport.OS_LINUX);
            Assert.assertTrue(linux.isSudoSupported());
            Assert.assertFalse(linux.isAllowSudo());

            HostSudoSupport macos = new HostSudoSupport(tmp.resolve("macos"), "Mac OS X", List.of(stubSudo), statusZero);
            Assert.assertEquals(macos.hostOsFamily(), HostSudoSupport.OS_MACOS);
            Assert.assertTrue(macos.isSudoSupported());
            Assert.assertFalse(macos.isAllowSudo());

            HostSudoSupport windows = new HostSudoSupport(tmp.resolve("win"), "Windows 11", List.of(stubSudo), statusZero);
            Assert.assertEquals(windows.hostOsFamily(), HostSudoSupport.OS_WINDOWS);
            Assert.assertFalse(windows.isSudoSupported());
            Assert.assertFalse(windows.isAllowSudo());
            Assert.assertFalse(windows.updateAllowSudo(true).allowSudo());

            HostSudoSupport missingCandidate = new HostSudoSupport(
                    tmp.resolve("missing-bin"), "Linux", List.of(tmp.resolve("does-not-exist-sudo")), statusZero);
            Assert.assertFalse(missingCandidate.isSudoSupported());
            Assert.assertFalse(missingCandidate.isAllowSudo());

            Path nonExec = writeText(tmp.resolve("non-exec-sudo"), "#!/bin/sh\nexit 0\n", PERMS_0600);
            HostSudoSupport nonExecCandidate = new HostSudoSupport(
                    tmp.resolve("non-exec-home"), "Linux", List.of(nonExec), statusZero);
            Assert.assertFalse(nonExecCandidate.isSudoSupported());
            Assert.assertFalse(nonExecCandidate.isAllowSudo());
        } finally {
            deleteRecursively(tmp);
        }
    }

    @DataProvider(name = "settingsParityCases")
    public Object[][] settingsParityCases() {
        return new Object[][]{
                {"canonical_true_with_timestamp", "{\"allowSudo\":true,\"updatedAtMs\":1}\n", PERMS_0600, true},
                {"canonical_true_spaced", "{\"allowSudo\": true}\n", PERMS_0600, true},
                {"canonical_true_after_timestamp", "{\"updatedAtMs\":1,\"allowSudo\":true}\n", PERMS_0600, true},
                {"canonical_false", "{\"allowSudo\":false}\n", PERMS_0600, false},
                {"legacy_enableSudo_only", "{\"enableSudo\":true}\n", PERMS_0600, false},
                {"canonical_false_with_legacy_true", "{\"allowSudo\":false,\"enableSudo\":true}\n", PERMS_0600, false},
                {"trailing_typo_truee", "{\"allowSudo\":truee}\n", PERMS_0600, false},
                {"string_true", "{\"allowSudo\":\"true\"}\n", PERMS_0600, false},
                {"world_readable_0644", "{\"allowSudo\":true}\n", PERMS_0644, false},
        };
    }

    @Test(dataProvider = "settingsParityCases")
    public void javaAndShimParityMatrix(
            String caseName,
            String jsonContent,
            Set<PosixFilePermission> perms,
            boolean expectedAllowed) throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-sudo-parity-");
        try {
            if (!isPosix(tmp) && PERMS_0644.equals(perms)) {
                return;
            }
            Path home = tmp.resolve("home");
            Files.createDirectories(home);
            Path stubSudo = createStubSudoBinary(tmp.resolve("bin"));
            Path statusZero = writeText(tmp.resolve("proc-status"), "NoNewPrivs:\t0\n", PERMS_0600);
            writeText(home.resolve("host-settings.json"), jsonContent, perms);

            HostSudoSupport support = new HostSudoSupport(home, "Linux", List.of(stubSudo), statusZero);
            Assert.assertEquals(support.isAllowSudo(), expectedAllowed, "Java allowSudo mismatch for " + caseName);

            assertShimMatches(support, expectedAllowed, caseName);
        } finally {
            deleteRecursively(tmp);
        }
    }

    @Test
    public void symlinkAndMissingSettingsFailClosedInJavaAndShim() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-sudo-special-");
        try {
            Path stubSudo = createStubSudoBinary(tmp.resolve("bin"));
            Path statusZero = writeText(tmp.resolve("proc-status"), "NoNewPrivs:\t0\n", PERMS_0600);

            Path missingHome = tmp.resolve("missing-home");
            HostSudoSupport missingSupport = new HostSudoSupport(missingHome, "Linux", List.of(stubSudo), statusZero);
            Assert.assertFalse(missingSupport.isAllowSudo());
            Files.deleteIfExists(missingSupport.snapshot().hostSettingsPath());
            assertShimMatches(missingSupport, false, "missing_host_settings");

            if (isPosix(tmp)) {
                Path symlinkHome = tmp.resolve("symlink-home");
                Files.createDirectories(symlinkHome);
                Path realTarget = writeText(tmp.resolve("real-settings.json"), "{\"allowSudo\":true}\n", PERMS_0600);
                Path symlinkPath = symlinkHome.resolve("host-settings.json");
                Files.createSymbolicLink(symlinkPath, realTarget);

                HostSudoSupport symlinkSupport = new HostSudoSupport(symlinkHome, "Linux", List.of(stubSudo), statusZero);
                Assert.assertFalse(symlinkSupport.isAllowSudo());
                Assert.assertTrue(Files.isSymbolicLink(symlinkPath));
                assertShimMatches(symlinkSupport, false, "symlink_host_settings");
            }
        } finally {
            deleteRecursively(tmp);
        }
    }

    @Test
    public void updateAllowSudoTogglesJavaStateAndShimDynamically() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-sudo-toggle-");
        try {
            Path stubSudo = createStubSudoBinary(tmp.resolve("bin"));
            Path statusZero = writeText(tmp.resolve("proc-status"), "NoNewPrivs:\t0\n", PERMS_0600);
            HostSudoSupport support = new HostSudoSupport(tmp.resolve("home"), "Linux", List.of(stubSudo), statusZero);

            Assert.assertFalse(support.isAllowSudo());
            assertShimMatches(support, false, "initial_default_off");

            HostSudoSupport.Snapshot enabled = support.updateAllowSudo(true);
            Assert.assertTrue(enabled.allowSudo());
            Assert.assertTrue(support.isAllowSudo());
            assertShimMatches(support, true, "toggled_on");

            HostSudoSupport.Snapshot disabled = support.updateAllowSudo(false);
            Assert.assertFalse(disabled.allowSudo());
            Assert.assertFalse(support.isAllowSudo());
            assertShimMatches(support, false, "toggled_off");
        } finally {
            deleteRecursively(tmp);
        }
    }

    @Test
    public void parseLinuxProcNoNewPrivsLockedHandlesExpectedInputs() {
        Assert.assertTrue(HostSudoSupport.parseLinuxProcNoNewPrivsLocked("Name:\tbash\nNoNewPrivs:\t1\n"));
        Assert.assertFalse(HostSudoSupport.parseLinuxProcNoNewPrivsLocked("Name:\tbash\nNoNewPrivs:\t0\n"));
        Assert.assertFalse(HostSudoSupport.parseLinuxProcNoNewPrivsLocked(null));
        Assert.assertFalse(HostSudoSupport.parseLinuxProcNoNewPrivsLocked(""));
        Assert.assertFalse(HostSudoSupport.parseLinuxProcNoNewPrivsLocked("   \n\t  "));
    }

    private static void assertShimMatches(HostSudoSupport support, boolean expectedAllowed, String caseName)
            throws Exception {
        if (HostSudoSupport.OS_WINDOWS.equals(HostSudoSupport.detectHostOsFamily(System.getProperty("os.name", "")))) {
            return;
        }
        Path shBin = Path.of("/bin/sh");
        if (!Files.isExecutable(shBin)) {
            return;
        }
        if (expectedAllowed && isCurrentProcessNoNewPrivsLocked()) {
            return;
        }
        Path shimPath = support.snapshot().noSudoBinDir().resolve("sudo");
        Assert.assertTrue(Files.isRegularFile(shimPath, LinkOption.NOFOLLOW_LINKS), "Missing sudo shim for " + caseName);

        ProcessBuilder pb = new ProcessBuilder(shBin.toString(), shimPath.toString(), "probe-arg");
        pb.redirectErrorStream(true);
        Process proc = pb.start();
        String output = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        Assert.assertTrue(proc.waitFor(5, TimeUnit.SECONDS), "sudo shim timed out for " + caseName);
        int exit = proc.exitValue();
        if (expectedAllowed) {
            Assert.assertEquals(exit, 0, "Expected shim exit 0 for " + caseName + ", output=" + output);
            Assert.assertTrue(output.contains(STUB_MARKER), "Expected stub marker for " + caseName + ", output=" + output);
        } else {
            Assert.assertEquals(exit, 126, "Expected shim exit 126 for " + caseName + ", output=" + output);
            Assert.assertFalse(output.contains(STUB_MARKER), "Stub must not run for " + caseName + ", output=" + output);
        }
    }

    private static boolean isCurrentProcessNoNewPrivsLocked() {
        Path procSelf = Path.of("/proc/self/status");
        if (!Files.isReadable(procSelf)) {
            return false;
        }
        try {
            return HostSudoSupport.parseLinuxProcNoNewPrivsLocked(Files.readString(procSelf, StandardCharsets.UTF_8));
        } catch (IOException e) {
            return false;
        }
    }

    private static Path createStubSudoBinary(Path dir) throws IOException {
        Files.createDirectories(dir);
        Path stub = dir.resolve("sudo-stub");
        writeText(stub, "#!/bin/sh\nprintf '%s:%s\\n' '" + STUB_MARKER + "' \"$*\"\n", PERMS_0700);
        stub.toFile().setExecutable(true, true);
        return stub;
    }

    private static Path writeText(Path path, String content, Set<PosixFilePermission> perms) throws IOException {
        if (path.getParent() != null) {
            Files.createDirectories(path.getParent());
        }
        Files.writeString(path, content, StandardCharsets.UTF_8);
        if (isPosix(path)) {
            Files.setPosixFilePermissions(path, perms);
        }
        return path;
    }

    private static boolean isPosix(Path path) {
        try {
            return path.getFileSystem().supportedFileAttributeViews().contains("posix");
        } catch (Exception e) {
            return false;
        }
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (root == null || !Files.exists(root, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                }
            });
        }
    }
}
