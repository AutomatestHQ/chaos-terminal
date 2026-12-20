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
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Platform-safe unit tests for pure host shell, PATH, pipe, cwd, dimension, and POSIX signal
 * helpers in {@link PtyHostSupport}.
 */
public final class PtyHostSupportTest {

    @Test
    public void parsePosixSignalNumberMatchesLinuxAndDarwinTablesAndRejectsInvalid() {
        // Linux table (18/19/20)
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGHUP", false), 1);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGINT", false), 2);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGQUIT", false), 3);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGKILL", false), 9);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGTERM", false), 15);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGCONT", false), 18);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGSTOP", false), 19);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGTSTP", false), 20);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGWINCH", false), 28);

        // Darwin table (19/17/18)
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGHUP", true), 1);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGINT", true), 2);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGQUIT", true), 3);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGKILL", true), 9);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGTERM", true), 15);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGCONT", true), 19);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGSTOP", true), 17);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGTSTP", true), 18);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SIGWINCH", true), 28);

        // Prefix, whitespace, and case normalization
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("  cont ", false), 18);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("stop", true), 17);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("SigTstp", true), 18);
        Assert.assertEquals(PtyHostSupport.parsePosixSignalNumber("int", false), 2);

        // Host-OS single-arg overload matches detectHostOsFamily
        boolean hostIsMac = HostSudoSupport.OS_MACOS.equals(
                HostSudoSupport.detectHostOsFamily(System.getProperty("os.name", "Linux")));
        Assert.assertEquals(
                PtyHostSupport.parsePosixSignalNumber("SIGCONT"),
                hostIsMac ? 19 : 18);
        Assert.assertEquals(
                PtyHostSupport.parsePosixSignalNumber("SIGSTOP"),
                hostIsMac ? 17 : 19);
        Assert.assertEquals(
                PtyHostSupport.parsePosixSignalNumber("SIGTSTP"),
                hostIsMac ? 18 : 20);

        // Invalid signal names
        for (String bad : new String[]{null, "", "   ", "SIGFOO", "SIGUSR1", "9", "SIG", "SIGTERM2"}) {
            Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> PtyHostSupport.parsePosixSignalNumber(bad, false));
            Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> PtyHostSupport.parsePosixSignalNumber(bad, true));
        }
    }

    @Test
    public void clampDimensionAndPathHelpersHandleBoundaries() {
        Assert.assertEquals(PtyHostSupport.clampDimension(0, 80, 500), 80);
        Assert.assertEquals(PtyHostSupport.clampDimension(-10, 80, 500), 80);
        Assert.assertEquals(PtyHostSupport.clampDimension(Integer.MIN_VALUE, 24, 200), 24);
        Assert.assertEquals(PtyHostSupport.clampDimension(1, 80, 500), 1);
        Assert.assertEquals(PtyHostSupport.clampDimension(120, 80, 500), 120);
        Assert.assertEquals(PtyHostSupport.clampDimension(500, 80, 500), 500);
        Assert.assertEquals(PtyHostSupport.clampDimension(999, 80, 500), 500);

        Assert.assertEquals(PtyHostSupport.reQuotePathSep(), File.pathSeparator);

        String defaultStd = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
        Assert.assertEquals(PtyHostSupport.ensureStandardPosixPath(null), defaultStd);
        Assert.assertEquals(PtyHostSupport.ensureStandardPosixPath("   "), defaultStd);
        Assert.assertEquals(
                PtyHostSupport.ensureStandardPosixPath("/opt/custom/bin"),
                "/opt/custom/bin:" + defaultStd);
        Assert.assertEquals(
                PtyHostSupport.ensureStandardPosixPath(" /usr/bin :/opt/custom/bin: /bin "),
                "/usr/bin :/opt/custom/bin: /bin:/opt/homebrew/bin:/usr/local/bin:/usr/sbin:/sbin");
        Assert.assertEquals(PtyHostSupport.ensureStandardPosixPath(defaultStd), defaultStd);
    }

    @Test
    public void wslStubDetectionAndGitBashResolutionHandleAllLocations() throws Exception {
        Assert.assertFalse(PtyHostSupport.isWindowsWslBashStubPath(null));
        Assert.assertFalse(PtyHostSupport.isWindowsWslBashStubPath("   "));
        Assert.assertTrue(PtyHostSupport.isWindowsWslBashStubPath("C:\\Windows\\System32\\bash.exe"));
        Assert.assertTrue(PtyHostSupport.isWindowsWslBashStubPath("C:/windows/system32/bash.exe"));
        Assert.assertTrue(PtyHostSupport.isWindowsWslBashStubPath("C:\\Windows\\SysWOW64\\bash.exe"));
        Assert.assertTrue(
                PtyHostSupport.isWindowsWslBashStubPath("C:\\Users\\dev\\AppData\\Local\\Microsoft\\WindowsApps\\bash.exe"));
        Assert.assertFalse(PtyHostSupport.isWindowsWslBashStubPath("C:\\Program Files\\Git\\bin\\bash.exe"));
        Assert.assertFalse(PtyHostSupport.isWindowsWslBashStubPath("/bin/bash"));
        Assert.assertFalse(PtyHostSupport.isWindowsWslBashStubPath("bash.exe"));

        Path tmp = Files.createTempDirectory("chaosterm-pty-host-");
        try {
            Assert.assertNull(PtyHostSupport.resolveWindowsGitBashExecutable(null, null));
            Assert.assertNull(PtyHostSupport.resolveWindowsGitBashExecutable("  ; ; ", Map.of()));

            // WSL stub directory on PATH must be skipped even when bash.exe exists there.
            Path wslStub = touchFile(tmp.resolve("Windows").resolve("System32").resolve("bash.exe"));
            Assert.assertNull(PtyHostSupport.resolveWindowsGitBashExecutable(wslStub.getParent().toString(), Map.of()));

            // Real bash.exe on PATH wins after skipping WSL stub.
            Path pathBash = touchFile(tmp.resolve("git-on-path").resolve("bash.exe"));
            String pathEnv = wslStub.getParent() + ";" + pathBash.getParent();
            Assert.assertEquals(
                    PtyHostSupport.resolveWindowsGitBashExecutable(pathEnv, Map.of()),
                    pathBash.toString());

            // Fallback through ProgramFiles, ProgramW6432, and LOCALAPPDATA
            Path pf = tmp.resolve("pf");
            Path pfBash = touchFile(pf.resolve("Git").resolve("usr").resolve("bin").resolve("bash.exe"));
            Assert.assertEquals(
                    PtyHostSupport.resolveWindowsGitBashExecutable("", Map.of("ProgramFiles", pf.toString())),
                    pfBash.toString());

            Path pf64 = tmp.resolve("pf64");
            Path pf64Bash = touchFile(pf64.resolve("Git").resolve("bin").resolve("bash.exe"));
            Assert.assertEquals(
                    PtyHostSupport.resolveWindowsGitBashExecutable("", Map.of("ProgramW6432", pf64.toString())),
                    pf64Bash.toString());

            Path localApp = tmp.resolve("local");
            Path localBash = touchFile(localApp.resolve("Programs").resolve("Git").resolve("bin").resolve("bash.exe"));
            Assert.assertEquals(
                    PtyHostSupport.resolveWindowsGitBashExecutable("", Map.of("LOCALAPPDATA", localApp.toString())),
                    localBash.toString());
        } finally {
            deleteRecursively(tmp);
        }
    }

    @Test
    public void resolveShellCommandAndPowerShellSmokeStayPlatformSafe() {
        Assert.assertEquals(PtyHostSupport.resolveShellCommand(null, true), List.of("cmd.exe"));
        Assert.assertEquals(PtyHostSupport.resolveShellCommand("  ", true), List.of("cmd.exe"));
        Assert.assertEquals(PtyHostSupport.resolveShellCommand("/bin/zsh", true), List.of("cmd.exe"));
        Assert.assertEquals(PtyHostSupport.resolveShellCommand("powershell.exe", true), List.of("powershell.exe"));

        for (String bashReq : new String[]{"bash", "bash.exe", "C:\\Windows\\System32\\bash.exe"}) {
            List<String> resolved = PtyHostSupport.resolveShellCommand(bashReq, true);
            Assert.assertEquals(resolved.size(), 1);
            String exe = resolved.get(0);
            Assert.assertTrue(
                    "cmd.exe".equals(exe)
                            || (exe.toLowerCase(Locale.ROOT).endsWith("bash.exe")
                                    && !PtyHostSupport.isWindowsWslBashStubPath(exe)),
                    "Unexpected Windows bash resolution: " + exe);
        }

        Assert.assertEquals(PtyHostSupport.resolveShellCommand("fish", false), List.of("fish"));
        List<String> missingAbs = PtyHostSupport.resolveShellCommand("/nonexistent/chaosterm-no-shell", false);
        Assert.assertFalse(missingAbs.isEmpty());
        Assert.assertTrue(missingAbs.get(0).startsWith("/"));

        List<String> defaultPosix = PtyHostSupport.resolveShellCommand(null, false);
        Assert.assertFalse(defaultPosix.isEmpty());
        Assert.assertTrue(defaultPosix.get(0).startsWith("/"));

        if (Files.isExecutable(Path.of("/bin/sh"))) {
            Assert.assertEquals(PtyHostSupport.resolveShellCommand("/bin/sh", false), List.of("/bin/sh"));
        }

        String ps = PtyHostSupport.resolveWindowsPowerShellExecutable();
        if (ps != null) {
            Assert.assertTrue(Files.isRegularFile(Path.of(ps)), "Resolved PowerShell missing: " + ps);
        }
    }

    @Test
    public void normalizeWindowsPipeInputConvertsCrAndStripsBracketedPasteOnly() {
        Assert.assertEquals(PtyHostSupport.normalizeWindowsPipeInput(null).length, 0);
        Assert.assertEquals(PtyHostSupport.normalizeWindowsPipeInput(new byte[0]).length, 0);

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
        Assert.assertEquals(
                merged,
                "C:\\Windows\\System32;C:\\Tools\\Alpha;C:\\Program Files (x86)\\Tool;C:\\Tools\\$1\\bin;%UNKNOWN_VAR%\\bin");

        Assert.assertEquals(PtyHostSupport.mergeWindowsPathEntries(null, "", "  ", null), "");
    }

    @Test
    public void resolveUserHomeAndWorkingDirectoryHandleValidAndFallbackPaths() throws Exception {
        String home = PtyHostSupport.resolveUserHomeDirectory();
        Assert.assertNotNull(home);
        Assert.assertFalse(home.isBlank());
        Assert.assertTrue(Files.isDirectory(Path.of(home)), "Home directory does not exist: " + home);

        Assert.assertEquals(PtyHostSupport.resolveWorkingDirectory(null), home);
        Assert.assertEquals(PtyHostSupport.resolveWorkingDirectory("   "), home);
        Assert.assertEquals(PtyHostSupport.resolveWorkingDirectory("~"), home);
        Assert.assertEquals(PtyHostSupport.resolveWorkingDirectory("~/"), home);
        Assert.assertEquals(PtyHostSupport.resolveWorkingDirectory("~\\"), home);
        Assert.assertEquals(PtyHostSupport.resolveWorkingDirectory("~/nonexistent-chaosterm-dir-xyz"), home);

        Path tmp = Files.createTempDirectory("chaosterm-pty-cwd-");
        try {
            Assert.assertEquals(
                    PtyHostSupport.resolveWorkingDirectory(tmp.toString()),
                    tmp.toAbsolutePath().normalize().toString());
            Path regularFile = touchFile(tmp.resolve("not-a-dir.txt"));
            Assert.assertEquals(PtyHostSupport.resolveWorkingDirectory(regularFile.toString()), home);
            Assert.assertEquals(
                    PtyHostSupport.resolveWorkingDirectory(tmp.resolve("missing").toString()),
                    home);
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
        Assert.assertEquals(new String(actual, StandardCharsets.UTF_8), expected);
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
