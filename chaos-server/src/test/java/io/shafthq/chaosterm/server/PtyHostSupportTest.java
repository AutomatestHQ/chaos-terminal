package io.shafthq.chaosterm.server;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Platform-safe unit tests for pure host shell, PATH, pipe, cwd, dimension, and POSIX signal
 * helpers in {@link PtyHostSupport}.
 */
public final class PtyHostSupportTest {

    @Test
    public void parsePosixSignalNumberMatchesLinuxAndDarwinTablesAndRejectsInvalid() {
        // Linux table (18/19/20)
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGHUP", false)).isEqualTo(1);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGINT", false)).isEqualTo(2);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGQUIT", false)).isEqualTo(3);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGKILL", false)).isEqualTo(9);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGTERM", false)).isEqualTo(15);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGCONT", false)).isEqualTo(18);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGSTOP", false)).isEqualTo(19);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGTSTP", false)).isEqualTo(20);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGWINCH", false)).isEqualTo(28);

        // Darwin table (19/17/18)
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGHUP", true)).isEqualTo(1);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGINT", true)).isEqualTo(2);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGQUIT", true)).isEqualTo(3);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGKILL", true)).isEqualTo(9);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGTERM", true)).isEqualTo(15);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGCONT", true)).isEqualTo(19);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGSTOP", true)).isEqualTo(17);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGTSTP", true)).isEqualTo(18);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGWINCH", true)).isEqualTo(28);

        // Prefix, whitespace, and case normalization
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("  cont ", false)).isEqualTo(18);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("stop", true)).isEqualTo(17);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SigTstp", true)).isEqualTo(18);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("int", false)).isEqualTo(2);

        // Host-OS single-arg overload matches detectHostOsFamily
        boolean hostIsMac = HostSudoSupport.OS_MACOS.equals(
                HostSudoSupport.detectHostOsFamily(System.getProperty("os.name", "Linux")));
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGCONT")).isEqualTo(hostIsMac ? 19 : 18);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGSTOP")).isEqualTo(hostIsMac ? 17 : 19);
        Assertions.assertThat(PtyHostSupport.parsePosixSignalNumber("SIGTSTP")).isEqualTo(hostIsMac ? 18 : 20);

        // Invalid signal names
        for (String bad : new String[]{null, "", "   ", "SIGFOO", "SIGUSR1", "9", "SIG", "SIGTERM2"}) {
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> PtyHostSupport.parsePosixSignalNumber(bad, false)).actual();
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> PtyHostSupport.parsePosixSignalNumber(bad, true)).actual();
        }
    }

    @Test
    public void clampDimensionAndPathHelpersHandleBoundaries() {
        Assertions.assertThat(PtyHostSupport.clampDimension(0, 80, 500)).isEqualTo(80);
        Assertions.assertThat(PtyHostSupport.clampDimension(-10, 80, 500)).isEqualTo(80);
        Assertions.assertThat(PtyHostSupport.clampDimension(Integer.MIN_VALUE, 24, 200)).isEqualTo(24);
        Assertions.assertThat(PtyHostSupport.clampDimension(1, 80, 500)).isEqualTo(1);
        Assertions.assertThat(PtyHostSupport.clampDimension(120, 80, 500)).isEqualTo(120);
        Assertions.assertThat(PtyHostSupport.clampDimension(500, 80, 500)).isEqualTo(500);
        Assertions.assertThat(PtyHostSupport.clampDimension(999, 80, 500)).isEqualTo(500);

        Assertions.assertThat(PtyHostSupport.reQuotePathSep()).isEqualTo(File.pathSeparator);

        String defaultStd = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
        Assertions.assertThat(PtyHostSupport.ensureStandardPosixPath(null)).isEqualTo(defaultStd);
        Assertions.assertThat(PtyHostSupport.ensureStandardPosixPath("   ")).isEqualTo(defaultStd);
        Assertions.assertThat(PtyHostSupport.ensureStandardPosixPath("/opt/custom/bin")).isEqualTo("/opt/custom/bin:" + defaultStd);
        Assertions.assertThat(PtyHostSupport.ensureStandardPosixPath(" /usr/bin :/opt/custom/bin: /bin ")).isEqualTo("/usr/bin :/opt/custom/bin: /bin:/opt/homebrew/bin:/usr/local/bin:/usr/sbin:/sbin");
        Assertions.assertThat(PtyHostSupport.ensureStandardPosixPath(defaultStd)).isEqualTo(defaultStd);
    }

    @Test
    public void wslStubDetectionAndGitBashResolutionHandleAllLocations() throws Exception {
        Assertions.assertThat(PtyHostSupport.isWindowsWslBashStubPath(null)).isFalse();
        Assertions.assertThat(PtyHostSupport.isWindowsWslBashStubPath("   ")).isFalse();
        Assertions.assertThat(PtyHostSupport.isWindowsWslBashStubPath("C:\\Windows\\System32\\bash.exe")).isTrue();
        Assertions.assertThat(PtyHostSupport.isWindowsWslBashStubPath("C:/windows/system32/bash.exe")).isTrue();
        Assertions.assertThat(PtyHostSupport.isWindowsWslBashStubPath("C:\\Windows\\SysWOW64\\bash.exe")).isTrue();
        Assertions.assertThat(PtyHostSupport.isWindowsWslBashStubPath("C:\\Users\\dev\\AppData\\Local\\Microsoft\\WindowsApps\\bash.exe")).isTrue();
        Assertions.assertThat(PtyHostSupport.isWindowsWslBashStubPath("C:\\Program Files\\Git\\bin\\bash.exe")).isFalse();
        Assertions.assertThat(PtyHostSupport.isWindowsWslBashStubPath("/bin/bash")).isFalse();
        Assertions.assertThat(PtyHostSupport.isWindowsWslBashStubPath("bash.exe")).isFalse();

        Path tmp = Files.createTempDirectory("chaosterm-pty-host-");
        try {
            Assertions.assertThat(PtyHostSupport.resolveWindowsGitBashExecutable(null, null)).isNull();
            Assertions.assertThat(PtyHostSupport.resolveWindowsGitBashExecutable("  ; ; ", Map.of())).isNull();

            // WSL stub directory on PATH must be skipped even when bash.exe exists there.
            Path wslStub = touchFile(tmp.resolve("Windows").resolve("System32").resolve("bash.exe"));
            Assertions.assertThat(PtyHostSupport.resolveWindowsGitBashExecutable(wslStub.getParent().toString(), Map.of())).isNull();

            // Real bash.exe on PATH wins after skipping WSL stub.
            Path pathBash = touchFile(tmp.resolve("git-on-path").resolve("bash.exe"));
            String pathEnv = wslStub.getParent() + ";" + pathBash.getParent();
            Assertions.assertThat(PtyHostSupport.resolveWindowsGitBashExecutable(pathEnv, Map.of())).isEqualTo(pathBash.toString());

            // Fallback through ProgramFiles, ProgramW6432, and LOCALAPPDATA
            Path pf = tmp.resolve("pf");
            Path pfBash = touchFile(pf.resolve("Git").resolve("usr").resolve("bin").resolve("bash.exe"));
            Assertions.assertThat(PtyHostSupport.resolveWindowsGitBashExecutable("", Map.of("ProgramFiles", pf.toString()))).isEqualTo(pfBash.toString());

            Path pf64 = tmp.resolve("pf64");
            Path pf64Bash = touchFile(pf64.resolve("Git").resolve("bin").resolve("bash.exe"));
            Assertions.assertThat(PtyHostSupport.resolveWindowsGitBashExecutable("", Map.of("ProgramW6432", pf64.toString()))).isEqualTo(pf64Bash.toString());

            Path localApp = tmp.resolve("local");
            Path localBash = touchFile(localApp.resolve("Programs").resolve("Git").resolve("bin").resolve("bash.exe"));
            Assertions.assertThat(PtyHostSupport.resolveWindowsGitBashExecutable("", Map.of("LOCALAPPDATA", localApp.toString()))).isEqualTo(localBash.toString());
        } finally {
            deleteRecursively(tmp);
        }
    }

    @Test
    public void resolveShellCommandAndPowerShellSmokeStayPlatformSafe() {
        Assertions.assertThat(PtyHostSupport.resolveShellCommand(null, true)).isEqualTo(List.of("cmd.exe"));
        Assertions.assertThat(PtyHostSupport.resolveShellCommand("  ", true)).isEqualTo(List.of("cmd.exe"));
        Assertions.assertThat(PtyHostSupport.resolveShellCommand("/bin/zsh", true)).isEqualTo(List.of("cmd.exe"));
        Assertions.assertThat(PtyHostSupport.resolveShellCommand("powershell.exe", true)).isEqualTo(List.of("powershell.exe"));

        for (String bashReq : new String[]{"bash", "bash.exe", "C:\\Windows\\System32\\bash.exe"}) {
            List<String> resolved = PtyHostSupport.resolveShellCommand(bashReq, true);
            Assertions.assertThat(resolved.size()).isEqualTo(1);
            String exe = resolved.get(0);
            Assertions.assertThat("cmd.exe".equals(exe)
                            || (exe.toLowerCase(Locale.ROOT).endsWith("bash.exe")
                                    && !PtyHostSupport.isWindowsWslBashStubPath(exe))).as("%s", "Unexpected Windows bash resolution: " + exe).isTrue();
        }

        Assertions.assertThat(PtyHostSupport.resolveShellCommand("fish", false)).isEqualTo(List.of("fish"));
        List<String> missingAbs = PtyHostSupport.resolveShellCommand("/nonexistent/chaosterm-no-shell", false);
        Assertions.assertThat(missingAbs.isEmpty()).isFalse();
        Assertions.assertThat(missingAbs.get(0).startsWith("/")).isTrue();

        List<String> defaultPosix = PtyHostSupport.resolveShellCommand(null, false);
        Assertions.assertThat(defaultPosix.isEmpty()).isFalse();
        Assertions.assertThat(defaultPosix.get(0).startsWith("/")).isTrue();

        if (Files.isExecutable(Path.of("/bin/sh"))) {
            Assertions.assertThat(PtyHostSupport.resolveShellCommand("/bin/sh", false)).isEqualTo(List.of("/bin/sh"));
        }

        String ps = PtyHostSupport.resolveWindowsPowerShellExecutable();
        if (ps != null) {
            Assertions.assertThat(Files.isRegularFile(Path.of(ps))).as("%s", "Resolved PowerShell missing: " + ps).isTrue();
        }
    }

    @Test
    public void normalizeWindowsPipeInputConvertsCrAndStripsBracketedPasteOnly() {
        Assertions.assertThat(PtyHostSupport.normalizeWindowsPipeInput(null).length).isEqualTo(0);
        Assertions.assertThat(PtyHostSupport.normalizeWindowsPipeInput(new byte[0]).length).isEqualTo(0);

        assertBytesUtf8(PtyHostSupport.normalizeWindowsPipeInput(utf8("echo hi")), "echo hi");
        assertBytesUtf8(PtyHostSupport.normalizeWindowsPipeInput(utf8("a\rb")), "a\r\nb");
        assertBytesUtf8(PtyHostSupport.normalizeWindowsPipeInput(utf8("a\r")), "a\r\n");
        assertBytesUtf8(PtyHostSupport.normalizeWindowsPipeInput(utf8("a\r\nb")), "a\r\nb");
        assertBytesUtf8(PtyHostSupport.normalizeWindowsPipeInput(utf8("a\r\r\nb")), "a\r\n\r\nb");
        assertBytesUtf8(
                PtyHostSupport.normalizeWindowsPipeInput(utf8("\u001B[200~ls\r\u001B[201~\u001B[200~pwd\u001B[201~")),
                "ls\r\npwd");
        assertBytesUtf8(
                PtyHostSupport.normalizeWindowsPipeInput(utf8("\u001B[31mred\u001B[0m")),
                "\u001B[31mred\u001B[0m");
    }

    @Test
    public void mergeWindowsPathEntriesExpandsEnvDeduplicatesCaseInsensitivelyAndQuotesRegexChars() {
        Map<String, String> env = new HashMap<>();
        env.put("SystemRoot", "C:\\Windows");
        env.put("ProgramFiles(x86)", "C:\\Program Files (x86)");
        env.put("SPECIAL", "C:\\Tools\\$1\\bin");

        String merged = PtyHostSupport.mergeWindowsPathEntries(
                " %systemroot%\\System32 ; ; C:\\Tools\\Alpha ",
                " C:\\Windows\\system32 ; %ProgramFiles(x86)%\\Tool ; %SPECIAL% ",
                " c:\\tools\\alpha ; %UNKNOWN_VAR%\\bin ",
                env);
        Assertions.assertThat(merged).isEqualTo("C:\\Windows\\System32;C:\\Tools\\Alpha;C:\\Program Files (x86)\\Tool;C:\\Tools\\$1\\bin;%UNKNOWN_VAR%\\bin");

        Assertions.assertThat(PtyHostSupport.mergeWindowsPathEntries(null, "", "  ", null)).isEqualTo("");
    }

    @Test
    public void resolveUserHomeAndWorkingDirectoryHandleValidAndFallbackPaths() throws Exception {
        String home = PtyHostSupport.resolveUserHomeDirectory();
        Assertions.assertThat(home).isNotNull();
        Assertions.assertThat(home.isBlank()).isFalse();
        Assertions.assertThat(Files.isDirectory(Path.of(home))).as("%s", "Home directory does not exist: " + home).isTrue();

        Assertions.assertThat(PtyHostSupport.resolveWorkingDirectory(null)).isEqualTo(home);
        Assertions.assertThat(PtyHostSupport.resolveWorkingDirectory("   ")).isEqualTo(home);
        Assertions.assertThat(PtyHostSupport.resolveWorkingDirectory("~")).isEqualTo(home);
        Assertions.assertThat(PtyHostSupport.resolveWorkingDirectory("~/")).isEqualTo(home);
        Assertions.assertThat(PtyHostSupport.resolveWorkingDirectory("~\\")).isEqualTo(home);
        Assertions.assertThat(PtyHostSupport.resolveWorkingDirectory("~/nonexistent-chaosterm-dir-xyz")).isEqualTo(home);

        Path tmp = Files.createTempDirectory("chaosterm-pty-cwd-");
        try {
            Assertions.assertThat(PtyHostSupport.resolveWorkingDirectory(tmp.toString())).isEqualTo(tmp.toAbsolutePath().normalize().toString());
            Path regularFile = touchFile(tmp.resolve("not-a-dir.txt"));
            Assertions.assertThat(PtyHostSupport.resolveWorkingDirectory(regularFile.toString())).isEqualTo(home);
            Assertions.assertThat(PtyHostSupport.resolveWorkingDirectory(tmp.resolve("missing").toString())).isEqualTo(home);
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static Path touchFile(Path path) throws IOException {
        if (path.getParent() != null) {
            Files.createDirectories(path.getParent());
        }
        return Files.writeString(path, "", StandardCharsets.UTF_8);
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static void assertBytesUtf8(byte[] actual, String expected) {
        Assertions.assertThat(new String(actual, StandardCharsets.UTF_8)).isEqualTo(expected);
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
