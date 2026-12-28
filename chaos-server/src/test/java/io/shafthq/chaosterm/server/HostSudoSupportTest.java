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
import org.assertj.core.api.Assertions;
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
    private static final Set<PosixFilePermission> PERMS_0400 =
            PosixFilePermissions.fromString("r--------");
    private static final Set<PosixFilePermission> PERMS_0640 =
            PosixFilePermissions.fromString("rw-r-----");
    private static final Set<PosixFilePermission> PERMS_0604 =
            PosixFilePermissions.fromString("rw----r--");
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
            Assertions.assertThat(linux.hostOsFamily()).isEqualTo(HostSudoSupport.OS_LINUX);
            Assertions.assertThat(linux.isSudoSupported()).isTrue();
            Assertions.assertThat(linux.isAllowSudo()).isFalse();

            HostSudoSupport macos = new HostSudoSupport(tmp.resolve("macos"), "Mac OS X", List.of(stubSudo), statusZero);
            Assertions.assertThat(macos.hostOsFamily()).isEqualTo(HostSudoSupport.OS_MACOS);
            Assertions.assertThat(macos.isSudoSupported()).isTrue();
            Assertions.assertThat(macos.isAllowSudo()).isFalse();

            HostSudoSupport windows = new HostSudoSupport(tmp.resolve("win"), "Windows 11", List.of(stubSudo), statusZero);
            Assertions.assertThat(windows.hostOsFamily()).isEqualTo(HostSudoSupport.OS_WINDOWS);
            Assertions.assertThat(windows.isSudoSupported()).isFalse();
            Assertions.assertThat(windows.isAllowSudo()).isFalse();
            Assertions.assertThat(windows.updateAllowSudo(true).allowSudo()).isFalse();

            HostSudoSupport missingCandidate = new HostSudoSupport(
                    tmp.resolve("missing-bin"), "Linux", List.of(tmp.resolve("does-not-exist-sudo")), statusZero);
            Assertions.assertThat(missingCandidate.isSudoSupported()).isFalse();
            Assertions.assertThat(missingCandidate.isAllowSudo()).isFalse();

            if (isPosix(tmp)) {
                Path nonExec = writeText(tmp.resolve("non-exec-sudo"), "#!/bin/sh\nexit 0\n", PERMS_0600);
                HostSudoSupport nonExecCandidate = new HostSudoSupport(
                        tmp.resolve("non-exec-home"), "Linux", List.of(nonExec), statusZero);
                Assertions.assertThat(nonExecCandidate.isSudoSupported()).isFalse();
                Assertions.assertThat(nonExecCandidate.isAllowSudo()).isFalse();
            }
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
                {"nested_object", "{\"allowSudo\":false,\"nested\":{\"allowSudo\":true}}", PERMS_0600, false},
                {"json_array", "[{\"allowSudo\":true}]", PERMS_0600, false},
                {"duplicate_true_then_false", "{\"allowSudo\":true,\"allowSudo\":false}", PERMS_0600, false},
                {"duplicate_false_then_true", "{\"allowSudo\":false,\"allowSudo\":true}", PERMS_0600, false},
                {"duplicate_escaped_key", "{\"allowSudo\":true,\"\\u0061llowSudo\":false}", PERMS_0600, false},
                {"truncated_json", "{\"allowSudo\":true", PERMS_0600, false},
                {"trailing_garbage", "{\"allowSudo\":true}garbage", PERMS_0600, false},
                {"multiline_string_inject", "{\"allowSudo\":false,\"x\":\"a\\n\\\"allowSudo\\\":true\\n\"}", PERMS_0600, false},
                {"formfeed_ws", "{\"allowSudo\"\f:\ftrue}", PERMS_0600, false},
                {"vtab_ws", "{\"allowSudo\"\u000b:\u000btrue}", PERMS_0600, false},
                {"nul_byte_prefix", "\0{\"allowSudo\":true}", PERMS_0600, false},
                {"oversize_pad_before_true", "{\"allowSudo\":false,\"pad\":\"" + "a".repeat(16_500) + "\",\"allowSudo\":true}", PERMS_0600, false},
                {"oversize_after_true", "{\"allowSudo\":true}" + " ".repeat(16_500), PERMS_0600, false},
                {"non_finite_exp", "{\"allowSudo\":true,\"x\":1e309}", PERMS_0600, false},
                {"nan_value", "{\"allowSudo\":true,\"x\":NaN}", PERMS_0600, false},
                {"mode_0400_true", "{\"allowSudo\":true}", PERMS_0400, true},
                {"mode_0700_true", "{\"allowSudo\":true}", PERMS_0700, false},
                {"mode_0640_true", "{\"allowSudo\":true}", PERMS_0640, false},
                {"mode_0604_true", "{\"allowSudo\":true}", PERMS_0604, false},
                {"valid_multiline_true", "{\"allowSudo\"\n:\ntrue}\n", PERMS_0600, true},
                {"unicode_escaped_key_true", "{\"\\u0061llowSudo\":true}\n", PERMS_0600, true},
                {"int64_overflow_max_plus_one", "{\"allowSudo\":true,\"x\":9223372036854775808}", PERMS_0600, false},
                {"int64_underflow_min_minus_one", "{\"allowSudo\":true,\"x\":-9223372036854775809}", PERMS_0600, false},
                {"infinity_value", "{\"allowSudo\":true,\"x\":Infinity}", PERMS_0600, false},
                {"neg_infinity_value", "{\"allowSudo\":true,\"x\":-Infinity}", PERMS_0600, false},
                {"depth_8_valid", "{\"allowSudo\":true,\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{}}}}}}}}", PERMS_0600, true},
                {"depth_9_invalid", "{\"allowSudo\":true,\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{\"h\":{}}}}}}}}}", PERMS_0600, false},
                {"numeric_allowSudo_one", "{\"allowSudo\":1}", PERMS_0600, false},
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
            if (!isPosix(tmp) && !PERMS_0600.equals(perms) && !PERMS_0400.equals(perms)) {
                return;
            }
            Path home = tmp.resolve("home");
            Files.createDirectories(home);
            Path stubSudo = createStubSudoBinary(tmp.resolve("bin"));
            Path statusZero = writeText(tmp.resolve("proc-status"), "NoNewPrivs:\t0\n", PERMS_0600);
            writeText(home.resolve("host-settings.json"), jsonContent, perms);

            HostSudoSupport support = new HostSudoSupport(home, "Linux", List.of(stubSudo), statusZero);
            Assertions.assertThat(support.isAllowSudo()).as("%s", "Java allowSudo mismatch for " + caseName).isEqualTo(expectedAllowed);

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
            Assertions.assertThat(missingSupport.isAllowSudo()).isFalse();
            Files.deleteIfExists(missingSupport.snapshot().hostSettingsPath());
            assertShimMatches(missingSupport, false, "missing_host_settings");

            if (isPosix(tmp)) {
                Path symlinkHome = tmp.resolve("symlink-home");
                Files.createDirectories(symlinkHome);
                Path realTarget = writeText(tmp.resolve("real-settings.json"), "{\"allowSudo\":true}\n", PERMS_0600);
                Path symlinkPath = symlinkHome.resolve("host-settings.json");
                Files.createSymbolicLink(symlinkPath, realTarget);

                HostSudoSupport symlinkSupport = new HostSudoSupport(symlinkHome, "Linux", List.of(stubSudo), statusZero);
                Assertions.assertThat(symlinkSupport.isAllowSudo()).isFalse();
                Assertions.assertThat(Files.isSymbolicLink(symlinkPath)).isTrue();
                assertShimMatches(symlinkSupport, false, "symlink_host_settings");

                Path hardlinkHome = tmp.resolve("hardlink-home");
                Files.createDirectories(hardlinkHome);
                Path hardlinkPath = hardlinkHome.resolve("host-settings.json");
                Files.createLink(hardlinkPath, realTarget);

                HostSudoSupport hardlinkSupport = new HostSudoSupport(hardlinkHome, "Linux", List.of(stubSudo), statusZero);
                Assertions.assertThat(hardlinkSupport.isAllowSudo()).isFalse();
                assertShimMatches(hardlinkSupport, false, "hardlink_host_settings");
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

            Assertions.assertThat(support.isAllowSudo()).isFalse();
            assertShimMatches(support, false, "initial_default_off");

            HostSudoSupport.Snapshot enabled = support.updateAllowSudo(true);
            Assertions.assertThat(enabled.allowSudo()).isTrue();
            Assertions.assertThat(support.isAllowSudo()).isTrue();
            assertShimMatches(support, true, "toggled_on");

            HostSudoSupport.Snapshot disabled = support.updateAllowSudo(false);
            Assertions.assertThat(disabled.allowSudo()).isFalse();
            Assertions.assertThat(support.isAllowSudo()).isFalse();
            assertShimMatches(support, false, "toggled_off");
        } finally {
            deleteRecursively(tmp);
        }
    }

    @Test
    public void parseLinuxProcNoNewPrivsLockedHandlesExpectedInputs() {
        Assertions.assertThat(HostSudoSupport.parseLinuxProcNoNewPrivsLocked("Name:\tbash\nNoNewPrivs:\t1\n")).isTrue();
        Assertions.assertThat(HostSudoSupport.parseLinuxProcNoNewPrivsLocked("Name:\tbash\nNoNewPrivs:\t0\n")).isFalse();
        Assertions.assertThat(HostSudoSupport.parseLinuxProcNoNewPrivsLocked(null)).isFalse();
        Assertions.assertThat(HostSudoSupport.parseLinuxProcNoNewPrivsLocked("")).isFalse();
        Assertions.assertThat(HostSudoSupport.parseLinuxProcNoNewPrivsLocked("   \n\t  ")).isFalse();
    }

    @Test
    public void nnpExecPinsPython3FailsClosedWith126AndShimAcceptsMacOsAclMarker() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-nnp-pin-");
        try {
            Path binDir = tmp.resolve("bin-nosudo");
            Files.createDirectories(binDir);

            // Absent / untrusted interpreter paths must emit fail-closed #!/bin/sh exit 126 stub.
            for (String badPy : new String[]{"", "python3", "/tmp/bad\npath", "/tmp/bad\"path"}) {
                String stub = HostSudoSupport.renderNnpExecPythonScript(binDir, badPy);
                Assertions.assertThat(stub.startsWith("#!/bin/sh\n")).as("%s", "Expected #!/bin/sh fail-closed stub for: " + badPy).isTrue();
                Assertions.assertThat(stub.contains("/usr/bin/env python3")).isFalse();
                Assertions.assertThat(stub.contains("exit 126")).isTrue();
                if (Files.isExecutable(Path.of("/bin/sh"))) {
                    Path script = writeText(tmp.resolve("fail-closed.sh"), stub, PERMS_0700);
                    Process p = new ProcessBuilder("/bin/sh", script.toString(), "/bin/true")
                            .redirectErrorStream(true)
                            .start();
                    Assertions.assertThat(p.waitFor(5, TimeUnit.SECONDS)).isTrue();
                    Assertions.assertThat(p.exitValue()).isEqualTo(126);
                }
            }

            // Null path and >127-byte Linux BINPRM_BUF_SIZE shebang (including " -IS\n") fail closed.
            Assertions.assertThat(HostSudoSupport.renderNnpExecPythonScript(binDir, null).startsWith("#!/bin/sh\n")).isTrue();
            String overlongPy = "/" + "a".repeat(120); // "#!" + 121 chars + " -IS\n" = 128 bytes > 127
            Assertions.assertThat(HostSudoSupport.renderNnpExecPythonScript(binDir, overlongPy).startsWith("#!/bin/sh\n")).as("%s", "Overlong >127-byte shebang must fail closed").isTrue();
            String exact127Py = "/" + "a".repeat(119); // "#!" + 120 chars + " -IS\n" = 127 bytes <= 127
            Assertions.assertThat(HostSudoSupport.renderNnpExecPythonScript(binDir, exact127Py)
                    .startsWith("#!" + exact127Py + " -IS\n")).isTrue();

            // Python double-quoted string escaping neutralizes newlines, CR, NUL, quotes, and backslashes cross-platform.
            Assertions.assertThat(HostSudoSupport.pythonDoubleQuotedString("/tmp/ct\nline\rnext\0nul\"q\\s")).isEqualTo("/tmp/ct\\nline\\rnext\\x00nul\\\"q\\\\s");
            String realPy = HostSudoSupport.resolveTrustedPython3BinaryPath();
            String escapedTarget = !realPy.isEmpty() ? realPy : "/usr/bin/python3";
            if (!HostSudoSupport.OS_WINDOWS.equals(
                    HostSudoSupport.detectHostOsFamily(System.getProperty("os.name", "")))) {
                Path weirdDir = Path.of("/tmp/ct\nline\rnext\"q\\s");
                String escapedScript = HostSudoSupport.renderNnpExecPythonScript(weirdDir, escapedTarget);
                Assertions.assertThat(escapedScript.contains("_NOSUDO_BIN = \"/tmp/ct\\nline\\rnext\\\"q\\\\s\"")).as("%s", "Expected fully escaped Python string literal: " + escapedScript).isTrue();
            } else {
                Path winSafeDir = tmp.resolve("bin-nosudo");
                String winScript = HostSudoSupport.renderNnpExecPythonScript(winSafeDir, escapedTarget);
                String expectedEsc = HostSudoSupport.pythonDoubleQuotedString(winSafeDir.toString());
                Assertions.assertThat(winScript.contains("_NOSUDO_BIN = \"" + expectedEsc + "\"")).isTrue();
            }

            // Non-empty absolute pinned interpreter emits pinned -IS shebang & runtime availability exit 126 check.
            String missingAbsPy = "/nonexistent/chaosterm-missing-python3";
            String missingPinnedScript = HostSudoSupport.renderNnpExecPythonScript(binDir, missingAbsPy);
            Assertions.assertThat(missingPinnedScript.startsWith("#!" + missingAbsPy + " -IS\n")).isTrue();
            Assertions.assertThat(missingPinnedScript.contains("/usr/bin/env python3")).isFalse();
            Assertions.assertThat(missingPinnedScript.contains("os._exit(126)")).isTrue();

            if (!realPy.isEmpty() && Files.isExecutable(Path.of(realPy))) {
                Path pyScript = writeText(tmp.resolve("missing-pin.py"), missingPinnedScript, PERMS_0700);
                Process p = new ProcessBuilder(realPy, "-I", "-S", pyScript.toString(), "/bin/true")
                        .redirectErrorStream(true)
                        .start();
                Assertions.assertThat(p.waitFor(5, TimeUnit.SECONDS)).isTrue();
                Assertions.assertThat(p.exitValue()).isEqualTo(126);

                String validPinnedScript = HostSudoSupport.renderNnpExecPythonScript(binDir, realPy);
                Assertions.assertThat(validPinnedScript.startsWith("#!" + realPy + " -IS\n")).isTrue();
                Assertions.assertThat(validPinnedScript.contains("/usr/bin/env python3")).isFalse();
                Assertions.assertThat(validPinnedScript.contains("prctl(38, 1, 0, 0, 0)")).isTrue();
            }

            // Written guard files from HostSudoSupport must reflect pinned -IS nnp-exec and macOS '+' ACL glob.
            Path stubSudo = createStubSudoBinary(tmp.resolve("bin"));
            Path statusZero = writeText(tmp.resolve("proc-status"), "NoNewPrivs:\t0\n", PERMS_0600);
            HostSudoSupport support = new HostSudoSupport(tmp.resolve("home"), "Linux", List.of(stubSudo), statusZero);
            String writtenNnp = Files.readString(support.snapshot().nnpExecHelperPath(), StandardCharsets.UTF_8);
            Assertions.assertThat(writtenNnp.contains("/usr/bin/env python3")).isFalse();
            if (!realPy.isEmpty()) {
                Assertions.assertThat(writtenNnp.startsWith("#!" + realPy + " -IS\n")).isTrue();
            } else {
                Assertions.assertThat(writtenNnp.startsWith("#!/bin/sh\n")).isTrue();
            }

            // preparePosixShellCommand must isolate python3 with -I -S (or fall back to /bin/sh exit-126 stub).
            List<String> wrappedCmd = support.preparePosixShellCommand(List.of("/bin/true"), realPy, true);
            if (!realPy.isEmpty()) {
                Assertions.assertThat(wrappedCmd).isEqualTo(List.of(realPy, "-I", "-S", support.snapshot().nnpExecHelperPath().toString(), "/bin/true"));
                // Happy-path Linux execution enforces kernel NoNewPrivs=1 via prctl(38, 1, 0, 0, 0).
                if (HostSudoSupport.OS_LINUX.equals(HostSudoSupport.detectHostOsFamily(System.getProperty("os.name", "")))
                        && Files.isReadable(Path.of("/proc/self/status"))) {
                    List<String> probeCmd = support.preparePosixShellCommand(
                            List.of("/bin/cat", "/proc/self/status"), realPy, true);
                    Path nnpOut = Files.createTempFile(tmp, "chaosterm-nnp-out-", ".log");
                    Process nnpProc = new ProcessBuilder(probeCmd)
                            .redirectErrorStream(true)
                            .redirectOutput(nnpOut.toFile())
                            .start();
                    if (!nnpProc.waitFor(5, TimeUnit.SECONDS)) {
                        nnpProc.destroyForcibly();
                        Assertions.fail("nnp-exec probe timed out");
                    }
                    String statusOut = Files.readString(nnpOut, StandardCharsets.UTF_8);
                    Assertions.assertThat(nnpProc.exitValue()).as("%s", "nnp-exec failed: " + statusOut).isEqualTo(0);
                    Assertions.assertThat(HostSudoSupport.parseLinuxProcNoNewPrivsLocked(statusOut)).as("%s", "Expected NoNewPrivs: 1 under nnp-exec: " + statusOut).isTrue();

                    // Direct shebang execution (-IS) must also enforce NoNewPrivs=1 and isolated/no-site flags.
                    Path directOut = Files.createTempFile(tmp, "chaosterm-nnp-direct-", ".log");
                    Process directProc = new ProcessBuilder(
                                    support.snapshot().nnpExecHelperPath().toString(),
                                    "/bin/cat",
                                    "/proc/self/status")
                            .redirectErrorStream(true)
                            .redirectOutput(directOut.toFile())
                            .start();
                    if (!directProc.waitFor(5, TimeUnit.SECONDS)) {
                        directProc.destroyForcibly();
                        Assertions.fail("direct nnp-exec shebang probe timed out");
                    }
                    String directStatus = Files.readString(directOut, StandardCharsets.UTF_8);
                    Assertions.assertThat(directProc.exitValue()).as("%s", "direct nnp-exec failed: " + directStatus).isEqualTo(0);
                    Assertions.assertThat(HostSudoSupport.parseLinuxProcNoNewPrivsLocked(directStatus)).as("%s", "Expected NoNewPrivs: 1 under direct -IS shebang: " + directStatus).isTrue();

                    Path flagsScript = writeText(
                            tmp.resolve("check-is-flags.py"),
                            "#!" + realPy + " -IS\nimport sys\nprint(sys.flags.isolated, sys.flags.no_site)\n",
                            PERMS_0700);
                    Path flagsOut = Files.createTempFile(tmp, "chaosterm-nnp-flags-", ".log");
                    Process flagsProc = new ProcessBuilder(flagsScript.toString())
                            .redirectErrorStream(true)
                            .redirectOutput(flagsOut.toFile())
                            .start();
                    if (!flagsProc.waitFor(5, TimeUnit.SECONDS)) {
                        flagsProc.destroyForcibly();
                        Assertions.fail("shebang -IS flag probe timed out");
                    }
                    String flagsText = Files.readString(flagsOut, StandardCharsets.UTF_8).trim();
                    Assertions.assertThat(flagsProc.exitValue()).as("%s", "shebang -IS probe failed: " + flagsText).isEqualTo(0);
                    Assertions.assertThat(flagsText).as("%s", "Expected isolated=1 and no_site=1 under -IS shebang").isEqualTo("1 1");
                }
            } else {
                Assertions.assertThat(wrappedCmd).isEqualTo(List.of("/bin/sh", support.snapshot().nnpExecHelperPath().toString(), "/bin/true"));
            }

            String writtenShim = Files.readString(support.snapshot().noSudoBinDir().resolve("sudo"), StandardCharsets.UTF_8);
            Assertions.assertThat(writtenShim.contains("-r[w-]-------\\ *|-r[w-]-------.\\ *|-r[w-]-------@\\ *|-r[w-]-------+\\ *")).isTrue();
            Assertions.assertThat(writtenShim.contains("(0o600,0o400)")).isTrue();

            // Java mode-output helper matches shim ACL indicator parity (space required after . / @ / +).
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rw-------  1 u g 20 file")).isTrue();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rw-------. 1 u g 20 file")).isTrue();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rw-------@ 1 u g 20 file")).isTrue();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rw-------+ 1 u g 20 file")).isTrue();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-r--------+ 1 u g 20 file")).isTrue();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rw-------+x 1 u g 20 file")).isFalse();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rw-------.x 1 u g 20 file")).isFalse();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rw-------@x 1 u g 20 file")).isFalse();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rw-r-----+ 1 u g 20 file")).isFalse();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rwx-------+ 1 u g 20 file")).isFalse();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rw-------* 1 u g 20 file")).isFalse();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("-rw----r--  1 u g 20 file")).isFalse();
            Assertions.assertThat(HostSudoSupport.hasStrictPosixLsModeOutput("lrw-------  1 u g 20 file")).isFalse();
        } finally {
            deleteRecursively(tmp);
        }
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
            System.out.println("SKIP sudo shim allow-exec check for " + caseName + " (current process has NoNewPrivs=1)");
            return;
        }
        Path shimPath = support.snapshot().noSudoBinDir().resolve("sudo");
        Assertions.assertThat(Files.isRegularFile(shimPath, LinkOption.NOFOLLOW_LINKS)).as("%s", "Missing sudo shim for " + caseName).isTrue();

        Path outFile = Files.createTempFile("chaosterm-shim-out-", ".log");
        try {
            ProcessBuilder pb = new ProcessBuilder(shBin.toString(), shimPath.toString(), "probe-arg");
            pb.redirectErrorStream(true);
            pb.redirectOutput(outFile.toFile());
            Process proc = pb.start();
            if (!proc.waitFor(5, TimeUnit.SECONDS)) {
                proc.destroyForcibly();
                Assertions.fail("sudo shim timed out for " + caseName);
            }
            String output = Files.readString(outFile, StandardCharsets.UTF_8);
            int exit = proc.exitValue();
            if (expectedAllowed) {
                Assertions.assertThat(exit).as("%s", "Expected shim exit 0 for " + caseName + ", output=" + output).isEqualTo(0);
                Assertions.assertThat(output.contains(STUB_MARKER)).as("%s", "Expected stub marker for " + caseName + ", output=" + output).isTrue();
            } else {
                Assertions.assertThat(exit).as("%s", "Expected shim exit 126 for " + caseName + ", output=" + output).isEqualTo(126);
                Assertions.assertThat(output.contains(STUB_MARKER)).as("%s", "Stub must not run for " + caseName + ", output=" + output).isFalse();
            }
        } finally {
            Files.deleteIfExists(outFile);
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

    @Test
    public void validateTrustedPosixExecutableChecksSymlinkAndTargetOwnership() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-sudo-exec-");
        try {
            if (!isPosix(tmp)) {
                return;
            }
            Path realExe = createStubSudoBinary(tmp.resolve("real"));
            Long fileUid = ((Number) Files.readAttributes(realExe, "unix:uid", LinkOption.NOFOLLOW_LINKS).get("uid")).longValue();
            long mismatchedUid = fileUid + 1L;

            Path symlinkExe = tmp.resolve("sudo-link");
            Files.createSymbolicLink(symlinkExe, realExe);

            // Relative path fails closed.
            Assertions.assertThat(HostSudoSupport.validateTrustedPosixExecutable(Path.of("sudo-stub"), fileUid)).isNull();
            // Matching owner UID passes for both direct executable and symlink.
            Assertions.assertThat(HostSudoSupport.validateTrustedPosixExecutable(realExe, fileUid)).isEqualTo(realExe.toRealPath());
            Assertions.assertThat(HostSudoSupport.validateTrustedPosixExecutable(symlinkExe, fileUid)).isEqualTo(realExe.toRealPath());
            // Null euid fails closed on non-root files and symlinks.
            if (fileUid != 0L) {
                Assertions.assertThat(HostSudoSupport.validateTrustedPosixExecutable(realExe, null)).isNull();
                Assertions.assertThat(HostSudoSupport.validateTrustedPosixExecutable(symlinkExe, null)).isNull();
                // Mismatched symlink UID and target UID both fail closed.
                Assertions.assertThat(HostSudoSupport.validateTrustedPosixExecutable(realExe, mismatchedUid)).isNull();
                Assertions.assertThat(HostSudoSupport.validateTrustedPosixExecutable(symlinkExe, mismatchedUid)).isNull();
            }
            // Group/world-writable target fails closed even when owned by euid.
            Path writableExe = createStubSudoBinary(tmp.resolve("writable"));
            Files.setPosixFilePermissions(writableExe, PosixFilePermissions.fromString("rwxrwxr-x"));
            Path writableLink = tmp.resolve("writable-link");
            Files.createSymbolicLink(writableLink, writableExe);
            Assertions.assertThat(HostSudoSupport.validateTrustedPosixExecutable(writableExe, fileUid)).isNull();
            Assertions.assertThat(HostSudoSupport.validateTrustedPosixExecutable(writableLink, fileUid)).isNull();
        } finally {
            deleteRecursively(tmp);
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
