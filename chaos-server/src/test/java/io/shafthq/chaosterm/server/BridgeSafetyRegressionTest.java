package io.shafthq.chaosterm.server;

import org.assertj.core.api.Assertions;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.testng.SkipException;
import org.testng.annotations.Test;

/**
 * Regression tests for Round 2 native bridge race, timeout, FIFO, signal, and ConPTY filter safety (#93).
 */
public final class BridgeSafetyRegressionTest {

    private static String readBridgeResource(String resourcePath) throws IOException {
        try (InputStream in = BridgeSafetyRegressionTest.class.getResourceAsStream(resourcePath)) {
            Assertions.assertThat(in).as("%s", "Missing bridge resource: " + resourcePath).isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static final long PWSH_PROBE_TIMEOUT_SECONDS = 25L;
    private static final long PWSH_ADD_TYPE_TIMEOUT_SECONDS = 60L;
    private static final long PWSH_GUARD_TIMEOUT_SECONDS = 30L;
    private static boolean pwshLookupDone;
    private static String cachedPwshBinary;

    private static synchronized String findPwshBinary() {
        if (pwshLookupDone) {
            return cachedPwshBinary;
        }
        List<String> candidates = List.of(
                System.getProperty("user.home", "") + "/.local/bin/pwsh",
                "pwsh",
                "powershell");
        for (String cand : candidates) {
            if (cand.startsWith("/")) {
                if (Files.isExecutable(Path.of(cand))) {
                    cachedPwshBinary = cand;
                    pwshLookupDone = true;
                    return cand;
                }
                continue;
            }
            Process p = null;
            try {
                p = new ProcessBuilder(
                                cand, "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.Major")
                        .redirectErrorStream(true)
                        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                        .start();
                boolean done = p.waitFor(PWSH_PROBE_TIMEOUT_SECONDS, TimeUnit.SECONDS);
                if (!done) {
                    p.destroyForcibly();
                    continue;
                }
                if (p.exitValue() == 0) {
                    cachedPwshBinary = cand;
                    pwshLookupDone = true;
                    return cand;
                }
            } catch (InterruptedException ie) {
                if (p != null) {
                    p.destroyForcibly();
                }
                Thread.currentThread().interrupt();
                return null;
            } catch (IOException | SecurityException ignored) {
            }
        }
        pwshLookupDone = true;
        return null;
    }

    private record ProcessRunResult(int exitCode, String output) {
    }

    private static void joinQuietly(Thread t, long timeoutMs) {
        try {
            t.join(timeoutMs);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
    }

    private static ProcessRunResult runProcessDrainingOutput(
            ProcessBuilder pb, long timeoutSeconds, String timeoutFailureMsg) throws Exception {
        Process p = pb.redirectErrorStream(true).start();
        AtomicReference<byte[]> captured = new AtomicReference<>(new byte[0]);
        AtomicReference<IOException> readErr = new AtomicReference<>();
        Thread drainer = new Thread(
                () -> {
                    try (InputStream in = p.getInputStream()) {
                        captured.set(in.readAllBytes());
                    } catch (IOException ioe) {
                        readErr.set(ioe);
                    }
                },
                "bridge-test-stdout-drain");
        drainer.setDaemon(true);
        drainer.start();
        boolean finished;
        try {
            finished = p.waitFor(timeoutSeconds, TimeUnit.SECONDS);
        } catch (InterruptedException ie) {
            p.destroyForcibly();
            joinQuietly(drainer, 2_000L);
            Thread.currentThread().interrupt();
            throw ie;
        }
        if (!finished) {
            p.destroyForcibly();
            joinQuietly(drainer, 2_000L);
            String partial = new String(captured.get(), StandardCharsets.UTF_8);
            Assertions.fail(timeoutFailureMsg + (partial.isEmpty() ? "" : ("\npartial output:\n" + partial)));
        }
        try {
            drainer.join(5_000L);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw ie;
        }
        if (drainer.isAlive()) {
            Assertions.fail("Subprocess stdout/stderr drain thread remained alive after exit (leaked pipe FD)");
        }
        if (readErr.get() != null) {
            throw readErr.get();
        }
        return new ProcessRunResult(p.exitValue(), new String(captured.get(), StandardCharsets.UTF_8));
    }

    @Test
    public void windowsConPtyBridgeGuardsResizeCloseSignalCodesHandlesAndDrain() throws IOException {
        String ps = readBridgeResource(PtySessionManager.WINDOWS_CONPTY_BRIDGE_RESOURCE);
        Assertions.assertThat(ps.contains("object pcLock = new object();")).isTrue();
        Assertions.assertThat(ps.contains("bool pcClosed = false;")).isTrue();
        Assertions.assertThat(ps.contains("if (!pcClosed && hPC != IntPtr.Zero)")).isTrue();
        Assertions.assertThat(ps.contains("ResizePseudoConsole(hPC, rz);")).isTrue();
        Assertions.assertThat(ps.contains("ClosePseudoConsole(pcToClose);")).isTrue();
        Assertions.assertThat(ps.contains("object procLock = new object();")).isTrue();
        Assertions.assertThat(ps.contains("bool procClosed = false;")).isTrue();
        Assertions.assertThat(ps.contains("if (!procClosed && pi.hProcess != IntPtr.Zero)")).isTrue();
        Assertions.assertThat(ps.contains("TerminateProcess(pi.hProcess, (uint)(128 + sig));")).isTrue();
        Assertions.assertThat(!ps.contains("TerminateProcess(hProcCopy, 130);")).isTrue();
        Assertions.assertThat(!ps.contains("hProcCopy")).isTrue();
        Assertions.assertThat(ps.contains("if (!SetHandleInformation(ptyInWrite, HANDLE_FLAG_INHERIT, 0)) return 71;")).isTrue();
        Assertions.assertThat(ps.contains("if (!SetHandleInformation(ptyOutRead, HANDLE_FLAG_INHERIT, 0)) return 71;")).isTrue();
        Assertions.assertThat(ps.contains("if (hr != 0) {\n                hPC = IntPtr.Zero;")
                || ps.contains("if (hr != 0) {\r\n                hPC = IntPtr.Zero;")).isTrue();
        Assertions.assertThat(ps.contains("if (lpSize == IntPtr.Zero || lpSize.ToInt64() <= 0) return 71;")).isTrue();
        Assertions.assertThat(ps.contains("Marshal.FreeHGlobal(attrList);")).isTrue();
        Assertions.assertThat(ps.contains("using System.Diagnostics;")).isTrue();
        Assertions.assertThat(ps.contains("Stopwatch.GetTimestamp()")).isTrue();
        Assertions.assertThat(ps.contains("Stopwatch.Frequency")).isTrue();
        Assertions.assertThat(!ps.contains("DateTime.UtcNow.Ticks")).isTrue();
        Assertions.assertThat(ps.contains("outProgressTs")).isTrue();
        Assertions.assertThat(ps.contains("Interlocked.Exchange(ref outProgressTs")).isTrue();
        Assertions.assertThat(ps.contains("idleCapTs")).isTrue();
        Assertions.assertThat(ps.contains("totalCapTs")).isTrue();
        Assertions.assertThat(!ps.contains("outPump.Join(400);")).isTrue();
    }

    @Test
    public void windowsDesktopAttachRejectsReparsePointBoundsTimeoutsAndTryEntersLock() throws IOException {
        String ps = readBridgeResource(PtySessionManager.WINDOWS_DESKTOP_ATTACH_RESOURCE);
        int reparseIdx = ps.indexOf("FileAttributes]::ReparsePoint");
        int ancestorIdx = ps.indexOf("$tokCheckDir");
        int readCallIdx = ps.indexOf("ReadAndConsumeTokenFile($tokFile)");
        Assertions.assertThat(reparseIdx > 0).as("%s", "Missing ReparsePoint check").isTrue();
        Assertions.assertThat(ancestorIdx > reparseIdx).as("%s", "Missing ancestor directory reparse point walk").isTrue();
        Assertions.assertThat(ancestorIdx < readCallIdx).as("%s", "ReparsePoint checks must precede ReadAndConsumeTokenFile").isTrue();
        Assertions.assertThat(ps.contains("FILE_FLAG_OPEN_REPARSE_POINT")).isTrue();
        Assertions.assertThat(ps.contains("GetFileInformationByHandle")).isTrue();
        Assertions.assertThat(ps.contains("FILE_ATTRIBUTE_REPARSE_POINT")).isTrue();
        Assertions.assertThat(ps.contains("SetFileInformationByHandle")).isTrue();
        Assertions.assertThat(ps.contains("FileDispositionInfo")).isTrue();
        Assertions.assertThat(ps.contains("MAX_TOKEN_FILE_BYTES = 256;")).isTrue();
        Assertions.assertThat(ps.contains("new byte[MAX_TOKEN_FILE_BYTES + 1]")).isTrue();
        Assertions.assertThat(ps.contains("private static volatile TcpClient sClient;")).isTrue();
        Assertions.assertThat(ps.contains("private static volatile Stream sStream;")).isTrue();
        Assertions.assertThat(ps.contains("BeginConnect(\"127.0.0.1\", port, null, null)")).isTrue();
        Assertions.assertThat(ps.contains("WaitHandle wh = ar.AsyncWaitHandle;")).isTrue();
        Assertions.assertThat(ps.contains("wh.WaitOne(CONNECT_TIMEOUT_MS, false)")).isTrue();
        int closeBeforeWh = ps.indexOf("sClient.Close();", ps.indexOf("wh.WaitOne"));
        int whClose = ps.indexOf("wh.Close();");
        Assertions.assertThat(closeBeforeWh > 0 && closeBeforeWh < whClose).as("%s", "sClient.Close() must precede wh.Close() on timeout").isTrue();
        Assertions.assertThat(ps.contains("catch (SocketException)")).isTrue();
        Assertions.assertThat(ps.contains("sStream.ReadTimeout = HANDSHAKE_TIMEOUT_MS;")).isTrue();
        Assertions.assertThat(ps.contains("sStream.WriteTimeout = WRITE_TIMEOUT_MS;")).isTrue();
        Assertions.assertThat(ps.contains("sStream.ReadTimeout = READ_IDLE_TIMEOUT_MS;")).isTrue();
        Assertions.assertThat(ps.contains("sClient.ReceiveTimeout = READ_IDLE_TIMEOUT_MS;")).isTrue();
        Assertions.assertThat(ps.contains("sClient.SendTimeout = WRITE_TIMEOUT_MS;")).isTrue();
        Assertions.assertThat(ps.contains("Monitor.TryEnter(sWriteLock, lockTimeoutMs, ref lockTaken);")).isTrue();
        Assertions.assertThat(ps.contains("TrySendFrame(OP_WINDOW_CLOSED, null, 0, CTRL_CLOSE_LOCK_TIMEOUT_MS);")).isTrue();
        Assertions.assertThat(ps.contains("[ValidateRange(1, 65535)]")).isTrue();
        Assertions.assertThat(ps.contains("FILE_TYPE_DISK")).isTrue();
        Assertions.assertThat(ps.contains("info.nNumberOfLinks != 1")).isTrue();
        Assertions.assertThat(ps.contains("GC.KeepAlive(sfh);")).isTrue();
        Assertions.assertThat(ps.contains("catch (ObjectDisposedException)")).isTrue();
        Assertions.assertThat(ps.contains("bool markedDelete = SetFileInformationByHandle(")).isTrue();
    }

    @Test
    public void windowsDesktopAttachReadAndConsumeTokenFileRuntime() throws Exception {
        if (!PtySessionManager.isWindowsHost()) {
            return;
        }
        String pwsh = findPwshBinary();
        if (pwsh == null) {
            throw new SkipException("pwsh/powershell unavailable on this host");
        }
        String ps = readBridgeResource(PtySessionManager.WINDOWS_DESKTOP_ATTACH_RESOURCE);
        Matcher m = Pattern.compile("(?s)Add-Type -Language CSharp -TypeDefinition @\"\\r?\\n(.*?)\\r?\\n\"@")
                .matcher(ps);
        Assertions.assertThat(m.find()).as("%s", "Could not extract C# definition from windows_desktop_attach.ps1").isTrue();

        Path tmpDir = Files.createTempDirectory("chaosterm-win-tok-test-");
        try {
            Path csFile = tmpDir.resolve("attach.cs");
            Files.writeString(csFile, m.group(1), StandardCharsets.UTF_8);
            Path driver = tmpDir.resolve("driver.ps1");
            String escapedCs = csFile.toString().replace("'", "''");
            String escapedDir = tmpDir.toString().replace("'", "''");
            String script = String.join("\n",
                    "Set-StrictMode -Version Latest",
                    "$ErrorActionPreference = 'Stop'",
                    "$cs = [System.IO.File]::ReadAllText('" + escapedCs + "')",
                    "Add-Type -Language CSharp -TypeDefinition $cs",
                    "$dir = '" + escapedDir + "'",
                    "$tok = ('a' * 64)",
                    "$valid = Join-Path $dir 'valid.tok'",
                    "[System.IO.File]::WriteAllText($valid, $tok + \"`n\", [System.Text.Encoding]::ASCII)",
                    "$got = [HostWinConsoleAttach]::ReadAndConsumeTokenFile($valid)",
                    "if ($got -ne $tok) { throw \"Expected token mismatch: got=[$got]\" }",
                    "if (Test-Path -LiteralPath $valid) { throw 'Valid token file was not deleted after consume' }",
                    "$big = Join-Path $dir 'big.tok'",
                    "[System.IO.File]::WriteAllText($big, ('b' * 300), [System.Text.Encoding]::ASCII)",
                    "if ($null -ne [HostWinConsoleAttach]::ReadAndConsumeTokenFile($big)) { throw 'Oversized file must fail' }",
                    "if (-not (Test-Path -LiteralPath $big)) { throw 'Oversized file must not be deleted' }",
                    "$orig = Join-Path $dir 'orig.tok'",
                    "$hard = Join-Path $dir 'hard.tok'",
                    "[System.IO.File]::WriteAllText($orig, ('c' * 64), [System.Text.Encoding]::ASCII)",
                    "New-Item -ItemType HardLink -Path $hard -Target $orig | Out-Null",
                    "if ($null -ne [HostWinConsoleAttach]::ReadAndConsumeTokenFile($hard)) { throw 'Hardlink must fail' }",
                    "if (-not (Test-Path -LiteralPath $orig) -or -not (Test-Path -LiteralPath $hard)) { throw 'Hardlink files must not be deleted' }",
                    "if ($null -ne [HostWinConsoleAttach]::ReadAndConsumeTokenFile($dir)) { throw 'Directory must fail' }",
                    "if ($null -ne [HostWinConsoleAttach]::ReadAndConsumeTokenFile((Join-Path $dir 'missing.tok'))) { throw 'Missing file must fail' }",
                    "Write-Output 'WIN_TOK_CONSUME_OK'");
            Files.writeString(driver, script, StandardCharsets.UTF_8);

            ProcessRunResult res = runProcessDrainingOutput(
                    new ProcessBuilder(pwsh, "-NoProfile", "-NonInteractive", "-File", driver.toString()),
                    PWSH_ADD_TYPE_TIMEOUT_SECONDS,
                    "pwsh ReadAndConsumeTokenFile runtime test timed out");
            Assertions.assertThat(res.exitCode()).as("%s", "pwsh failed: " + res.output()).isEqualTo(0);
            Assertions.assertThat(res.output().contains("WIN_TOK_CONSUME_OK"))
                    .as("%s", "Missing OK marker: " + res.output())
                    .isTrue();
        } finally {
            deleteRecursively(tmpDir);
        }
    }

    @Test
    public void filterConPtyPrivateModesHandlesAllSplitSequenceCarryBoundaries() throws Exception {
        String pwsh = findPwshBinary();
        if (pwsh == null) {
            throw new SkipException("pwsh/powershell unavailable on this host");
        }
        String ps = readBridgeResource(PtySessionManager.WINDOWS_CONPTY_BRIDGE_RESOURCE);
        Matcher m = Pattern.compile("(?s)Add-Type -Language CSharp -TypeDefinition @\"\\r?\\n(.*?)\\r?\\n\"@")
                .matcher(ps);
        Assertions.assertThat(m.find()).as("%s", "Could not extract C# definition from windows_conpty_bridge.ps1").isTrue();

        Path tmpDir = Files.createTempDirectory("chaosterm-conpty-filter-test-");
        try {
            Path csFile = tmpDir.resolve("bridge.cs");
            Files.writeString(csFile, m.group(1), StandardCharsets.UTF_8);
            Path driver = tmpDir.resolve("driver.ps1");
            String script = String.join("\n",
                    "Set-StrictMode -Version Latest",
                    "$ErrorActionPreference = 'Stop'",
                    "$cs = [System.IO.File]::ReadAllText('" + csFile.toString().replace("'", "''") + "')",
                    "Add-Type -Language CSharp -TypeDefinition $cs",
                    "function Run-SplitTest([byte[]]$inputBytes, [int[]]$chunkSizes) {",
                    "  $carry = New-Object byte[] 8",
                    "  [int]$carryLen = 0",
                    "  $work = New-Object byte[] ($inputBytes.Length + 16)",
                    "  $out = New-Object byte[] ($inputBytes.Length + 16)",
                    "  $ms = New-Object System.IO.MemoryStream",
                    "  $off = 0",
                    "  $ci = 0",
                    "  while ($off -lt $inputBytes.Length) {",
                    "    $sz = $chunkSizes[$ci % $chunkSizes.Length]",
                    "    $ci++",
                    "    if ($off + $sz -gt $inputBytes.Length) { $sz = $inputBytes.Length - $off }",
                    "    $chunk = New-Object byte[] $sz",
                    "    [System.Buffer]::BlockCopy($inputBytes, $off, $chunk, 0, $sz)",
                    "    $off += $sz",
                    "    $n = [HostWinConPtyBridge]::FilterConPtyPrivateModes($chunk, $sz, $carry, [ref]$carryLen, $work, $out)",
                    "    if ($n -gt 0) { $ms.Write($out, 0, $n) }",
                    "  }",
                    "  if ($carryLen -gt 0) { $ms.Write($carry, 0, $carryLen) }",
                    "  return [System.Text.Encoding]::ASCII.GetString($ms.ToArray())",
                    "}",
                    "$esc = [char]0x1B",
                    "$seqs = @(\"$esc[?9001h\", \"$esc[?9001l\", \"$esc[?1004h\", \"$esc[?1004l\")",
                    "foreach ($seq in $seqs) {",
                    "  $bytes = [System.Text.Encoding]::ASCII.GetBytes('A' + $seq + 'B')",
                    "  for ($split = 1; $split -le 7; $split++) {",
                    "    $got = Run-SplitTest $bytes @(($split + 1), 32)",
                    "    if ($got -ne 'AB') { throw \"Split $split failed: got=[$got]\" }",
                    "  }",
                    "  $got1 = Run-SplitTest $bytes @(1)",
                    "  if ($got1 -ne 'AB') { throw \"Byte-by-byte failed: got=[$got1]\" }",
                    "}",
                    "# Double ESC immediately before stripped mode",
                    "$dbl = [System.Text.Encoding]::ASCII.GetBytes(\"$esc$esc[?1004hOK\")",
                    "$gotDbl = Run-SplitTest $dbl @(1, 32)",
                    "if ($gotDbl -ne \"$esc\" + 'OK') { throw \"Double ESC failed\" }",
                    "# Partial prefix followed by mismatch must preserve all bytes",
                    "$mis = [System.Text.Encoding]::ASCII.GetBytes(\"$esc[?900X!\")",
                    "$gotMis = Run-SplitTest $mis @(4, 32)",
                    "if ($gotMis -ne \"$esc[?900X!\") { throw \"Mismatch failed: got=[$gotMis]\" }",
                    "# Trailing incomplete prefix must flush at EOF",
                    "$tail = [System.Text.Encoding]::ASCII.GetBytes(\"HI$esc[?90\")",
                    "$gotTail = Run-SplitTest $tail @(4, 32)",
                    "if ($gotTail -ne \"HI$esc[?90\") { throw \"EOF carry flush failed: got=[$gotTail]\" }",
                    "# Other CSI mode (bracketed paste) must pass through untouched",
                    "$bp = [System.Text.Encoding]::ASCII.GetBytes(\"$esc[?2004hZ\")",
                    "$gotBp = Run-SplitTest $bp @(3, 32)",
                    "if ($gotBp -ne \"$esc[?2004hZ\") { throw \"Bracketed paste altered\" }",
                    "Write-Output 'CONPTY_FILTER_OK'");
            Files.writeString(driver, script, StandardCharsets.UTF_8);

            ProcessRunResult res = runProcessDrainingOutput(
                    new ProcessBuilder(pwsh, "-NoProfile", "-NonInteractive", "-File", driver.toString()),
                    PWSH_ADD_TYPE_TIMEOUT_SECONDS,
                    "pwsh FilterConPtyPrivateModes test timed out");
            Assertions.assertThat(res.exitCode()).as("%s", "pwsh failed: " + res.output()).isEqualTo(0);
            Assertions.assertThat(res.output().contains("CONPTY_FILTER_OK"))
                    .as("%s", "Missing OK marker: " + res.output())
                    .isTrue();
        } finally {
            deleteRecursively(tmpDir);
        }
    }

    @Test
    public void windowsDesktopAttachReparsePointGuardRejectsSymlinkWithoutDeleting() throws Exception {
        String pwsh = findPwshBinary();
        if (pwsh == null) {
            throw new SkipException("pwsh/powershell unavailable on this host");
        }
        String ps = readBridgeResource(PtySessionManager.WINDOWS_DESKTOP_ATTACH_RESOURCE);
        int stopIdx = ps.indexOf("Add-Type -Language CSharp");
        Assertions.assertThat(stopIdx > 0).as("%s", "Could not locate Add-Type boundary").isTrue();
        String prefix = ps.substring(0, stopIdx);

        Path tmpDir = Files.createTempDirectory("chaosterm-win-reparse-test-");
        try {
            Path target = tmpDir.resolve("target.tok");
            Files.writeString(target, "a".repeat(64), StandardCharsets.US_ASCII);
            Path link = tmpDir.resolve("link.tok");
            try {
                Files.createSymbolicLink(link, target);
            } catch (AccessDeniedException | UnsupportedOperationException e) {
                if (PtySessionManager.isWindowsHost()) {
                    throw new SkipException("Windows host lacks symlink creation privilege: " + e.getMessage());
                }
                throw e;
            }

            Path driver = tmpDir.resolve("guard.ps1");
            Files.writeString(driver, prefix + "\nWrite-Output 'SHOULD_NOT_REACH'\nexit 0\n", StandardCharsets.UTF_8);

            ProcessBuilder pb = new ProcessBuilder(
                    pwsh, "-NoProfile", "-NonInteractive", "-File", driver.toString(), "-Port", "12345");
            pb.environment().put(DesktopTerminalLauncher.ENV_ATTACH_TOKEN_FILE, link.toString());
            ProcessRunResult res = runProcessDrainingOutput(
                    pb, PWSH_GUARD_TIMEOUT_SECONDS, "pwsh ReparsePoint guard test timed out");
            Assertions.assertThat(res.exitCode())
                    .as("%s", "Expected exit 78 for symlink token file; out=" + res.output())
                    .isEqualTo(78);
            Assertions.assertThat(Files.isSymbolicLink(link)).as("%s", "Rejected symlink must NOT be deleted").isTrue();
            Assertions.assertThat(Files.exists(target)).as("%s", "Target of rejected symlink must NOT be deleted").isTrue();
        } finally {
            deleteRecursively(tmpDir);
        }
    }

    @Test(groups = "posix-pty")
    public void posixAndTmuxBridgeSafetyPythonSuitePasses() throws Exception {
        Path script = Path.of("..", "scripts", "test_bridge_safety.py");
        if (!Files.isRegularFile(script)) {
            script = Path.of("scripts", "test_bridge_safety.py");
        }
        Assertions.assertThat(Files.isRegularFile(script)).as("%s", "Missing scripts/test_bridge_safety.py").isTrue();
        ProcessRunResult res = runProcessDrainingOutput(
                new ProcessBuilder(
                        PtySessionManager.resolvePython3BinaryPath(),
                        "-u",
                        script.toAbsolutePath().normalize().toString()),
                120L,
                "scripts/test_bridge_safety.py timed out");
        Assertions.assertThat(res.exitCode())
                .as("%s", "Python bridge safety suite failed:\n" + res.output())
                .isEqualTo(0);
    }

    @Test
    public void drainBeforeWaitForAvoidsPipeBufferDeadlockAndRestoresInterrupt() throws Exception {
        String python = PtySessionManager.resolvePython3BinaryPath();
        // Emit 256 KiB (> 64 KiB OS pipe buffer) so waitFor-before-drain would deadlock.
        ProcessRunResult burst = runProcessDrainingOutput(
                new ProcessBuilder(python, "-c", "import sys; sys.stdout.write('X' * (256 * 1024)); sys.stdout.flush()"),
                15L,
                "256 KiB stdout burst timed out (pipe deadlock)");
        Assertions.assertThat(burst.exitCode()).isEqualTo(0);
        Assertions.assertThat(burst.output().length()).isEqualTo(256 * 1024);

        // Pre-interrupted thread must throw InterruptedException, preserve interrupt flag, and destroy child.
        Thread.currentThread().interrupt();
        try {
            Assertions.assertThatThrownBy(() -> runProcessDrainingOutput(
                            new ProcessBuilder(python, "-c", "import time; time.sleep(30)"),
                            15L,
                            "interrupted child should not time out"))
                    .isInstanceOf(InterruptedException.class);
            Assertions.assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
    }

    private static void deleteRecursively(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var walk = Files.walk(root)) {
            walk.sorted((a, b) -> b.getNameCount() - a.getNameCount())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        } catch (IOException ignored) {
        }
    }
}
