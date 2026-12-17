package io.shafthq.chaosterm.server;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Cross-platform Windows compatibility regression tests covering:
 * Issue #7 (Windows 11 24H2+ Registry/CIM hardware fallback),
 * Issue #9 (Windows POSIX shell fallback to cmd.exe),
 * Issue #10 (piped cmd.exe fallback CR-only and bracketed-paste normalization), and
 * Issue #13 (live Windows Registry PATH expansion and deduplicating merge).
 */
public final class WindowsCompatibilityTest {

    @Test
    public void windowsShellResolutionFallsBackFromPosixPathsToCmdExe() {
        Assert.assertEquals(PtySessionManager.resolveShellCommand(null, true), List.of("cmd.exe"));
        Assert.assertEquals(PtySessionManager.resolveShellCommand("   ", true), List.of("cmd.exe"));
        Assert.assertEquals(PtySessionManager.resolveShellCommand("/bin/bash", true), List.of("cmd.exe"));
        Assert.assertEquals(PtySessionManager.resolveShellCommand("/bin/sh", true), List.of("cmd.exe"));
        Assert.assertEquals(PtySessionManager.resolveShellCommand("/bin/zsh", true), List.of("cmd.exe"));
        Assert.assertEquals(PtySessionManager.resolveShellCommand("/usr/bin/bash", true), List.of("cmd.exe"));
        Assert.assertEquals(
                PtySessionManager.resolveShellCommand("powershell.exe", true),
                List.of("powershell.exe"));
        Assert.assertEquals(
                PtySessionManager.resolveShellCommand("pwsh.exe", true),
                List.of("pwsh.exe"));
        Assert.assertEquals(
                PtySessionManager.resolveShellCommand("/bin/bash", false),
                List.of("/bin/bash", "--login", "-i"));
    }

    @Test
    public void windowsPipeInputStripsBracketedPasteAndNormalizesCrToCrLf() {
        byte[] bracketedAndCr = "\u001B[200~whoami\u001B[201~\r".getBytes(StandardCharsets.UTF_8);
        Assert.assertEquals(
                new String(PtySessionManager.normalizeWindowsPipeInput(bracketedAndCr), StandardCharsets.UTF_8),
                "whoami\r\n");

        byte[] alreadyCrLf = "dir\r\n".getBytes(StandardCharsets.UTF_8);
        Assert.assertEquals(
                new String(PtySessionManager.normalizeWindowsPipeInput(alreadyCrLf), StandardCharsets.UTF_8),
                "dir\r\n");

        byte[] bareLf = "echo hi\n".getBytes(StandardCharsets.UTF_8);
        Assert.assertEquals(
                new String(PtySessionManager.normalizeWindowsPipeInput(bareLf), StandardCharsets.UTF_8),
                "echo hi\n");

        byte[] mixedMultiLine = "\u001B[200~cd C:\\dev\rdir\r\n\u001B[201~\r".getBytes(StandardCharsets.UTF_8);
        Assert.assertEquals(
                new String(PtySessionManager.normalizeWindowsPipeInput(mixedMultiLine), StandardCharsets.UTF_8),
                "cd C:\\dev\r\ndir\r\n\r\n");
    }

    @Test
    public void windowsRegistryPathMergeExpandsVarsAndDeduplicatesCaseInsensitively() {
        Map<String, String> env = Map.of(
                "SystemRoot", "C:\\Windows",
                "USERPROFILE", "C:\\Users\\Dev");
        String merged = PtySessionManager.mergeWindowsPathEntries(
                "%SystemRoot%\\system32;C:\\Program Files\\Git\\cmd",
                "%USERPROFILE%\\.local\\bin;c:\\windows\\System32;C:\\Tools\\NewSdk",
                "C:\\Program Files\\Git\\cmd;C:\\Legacy",
                env);
        Assert.assertEquals(
                merged,
                "C:\\Windows\\system32;C:\\Program Files\\Git\\cmd;C:\\Users\\Dev\\.local\\bin;C:\\Tools\\NewSdk;C:\\Legacy");
    }

    @Test
    public void windowsRegistryParserExtractsProductAndBoardValuesWithoutWmic() {
        String regOut =
                "\r\nHKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS\r\n"
                        + "    SystemProductName    REG_SZ    Workstation Pro 16\r\n"
                        + "    BaseBoardProduct     REG_SZ    WS-BOARD-X1\r\n";
        Assert.assertEquals(
                HostHardwareGuard.parseWindowsRegQueryValue(regOut, "SystemProductName"),
                "Workstation Pro 16");
        Assert.assertEquals(
                HostHardwareGuard.parseWindowsRegQueryValue(regOut, "BaseBoardProduct"),
                "WS-BOARD-X1");
    }

    @Test
    public void windowsTerminalDetectionHandlesAppExecutionAliasReparsePoints() throws IOException {
        Path tmp = Files.createTempDirectory("chaosterm-wt-alias");
        try {
            Path windowsApps = tmp.resolve("Microsoft").resolve("WindowsApps");
            Files.createDirectories(windowsApps);
            Path missingTarget = tmp.resolve("nonexistent-target-wt.exe");
            Path aliasWt = windowsApps.resolve("wt.exe");
            Files.createSymbolicLink(aliasWt, missingTarget);

            String detectedFromLocalAppData =
                    DesktopTerminalLauncher.findWindowsTerminalExecutable(
                            Map.of("LOCALAPPDATA", tmp.toString()));
            Assert.assertEquals(detectedFromLocalAppData, aliasWt.toString());

            Path pathDir = tmp.resolve("path-bin");
            Files.createDirectories(pathDir);
            Path pathAliasWt = pathDir.resolve("wt.exe");
            Files.createSymbolicLink(pathAliasWt, missingTarget);

            String detectedFromPath =
                    DesktopTerminalLauncher.findWindowsTerminalExecutable(
                            Map.of("PATH", pathDir.toString()));
            Assert.assertEquals(detectedFromPath, pathAliasWt.toString());
        } finally {
            Files.deleteIfExists(tmp.resolve("path-bin").resolve("wt.exe"));
            Files.deleteIfExists(tmp.resolve("path-bin"));
            Files.deleteIfExists(tmp.resolve("Microsoft").resolve("WindowsApps").resolve("wt.exe"));
            Files.deleteIfExists(tmp.resolve("Microsoft").resolve("WindowsApps"));
            Files.deleteIfExists(tmp.resolve("Microsoft"));
            Files.deleteIfExists(tmp);
        }
    }

    @Test
    public void windowsBridgeScriptsEnforceConPtyStdHandlesSignalLenPrivateModesAndDisableQuickEdit()
            throws IOException {
        String conptyScript;
        try (InputStream in =
                WindowsCompatibilityTest.class.getResourceAsStream(
                        PtySessionManager.WINDOWS_CONPTY_BRIDGE_RESOURCE)) {
            Assert.assertNotNull(in);
            conptyScript = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        Assert.assertTrue(conptyScript.contains("STARTF_USESTDHANDLES = 0x00000100"));
        Assert.assertTrue(conptyScript.contains("si.StartupInfo.hStdInput = IntPtr.Zero"));
        Assert.assertTrue(conptyScript.contains("op == OP_SIGNAL && (len == 1 || len == 4)"));
        Assert.assertTrue(conptyScript.contains("ptyIn.WriteByte(0x1C)"));
        Assert.assertTrue(conptyScript.contains("FilterConPtyPrivateModes"));
        Assert.assertTrue(conptyScript.contains("PM_9001_ON"));
        Assert.assertTrue(conptyScript.contains("PM_1004_ON"));

        String attachScript;
        try (InputStream in =
                WindowsCompatibilityTest.class.getResourceAsStream(
                        PtySessionManager.WINDOWS_DESKTOP_ATTACH_RESOURCE)) {
            Assert.assertNotNull(in);
            attachScript = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        Assert.assertTrue(attachScript.contains("ENABLE_QUICK_EDIT_MODE = 0x0040"));
        Assert.assertTrue(attachScript.contains("ENABLE_EXTENDED_FLAGS = 0x0080"));
        Assert.assertTrue(attachScript.contains("origInMode | ENABLE_EXTENDED_FLAGS"));
    }

    @Test
    public void windowsExternalConfigPathPrefersAppDataOverDotConfig() throws IOException {
        Path tmp = Files.createTempDirectory("chaosterm-win-cfg-pref");
        String prevOs = System.getProperty("os.name");
        String prevHome = System.getProperty("user.home");
        try {
            Path fakeHome = tmp.resolve("home");
            Path fakeAppData = tmp.resolve("AppData").resolve("Roaming");
            Path dotCfg = fakeHome.resolve(".config").resolve("chaos-terminal").resolve("chaosterm-lock.properties");
            Path appCfg = fakeAppData.resolve("chaos-terminal").resolve("chaosterm-lock.properties");
            Files.createDirectories(dotCfg.getParent());
            Files.createDirectories(appCfg.getParent());
            Files.writeString(dotCfg, "LOCKED_PRODUCTION_BUILD=true\n", StandardCharsets.UTF_8);
            Files.writeString(appCfg, "LOCKED_PRODUCTION_BUILD=true\n", StandardCharsets.UTF_8);

            System.setProperty("os.name", "Windows 11");
            System.setProperty("user.home", fakeHome.toString());
            Path resolved = BuildLockConfig.resolveDefaultExternalConfigPath(
                    Map.of("APPDATA", fakeAppData.toString()));
            Assert.assertEquals(resolved, appCfg.toAbsolutePath().normalize());
        } finally {
            if (prevOs != null) {
                System.setProperty("os.name", prevOs);
            }
            if (prevHome != null) {
                System.setProperty("user.home", prevHome);
            }
            Files.walk(tmp)
                    .sorted(java.util.Comparator.reverseOrder())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        }
    }
}
