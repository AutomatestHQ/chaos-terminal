package io.shafthq.chaosterm.server;

import org.assertj.core.api.Assertions;

import io.shafthq.chaosterm.core.SessionSummary;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiConsumer;
import org.testng.annotations.Test;

/**
 * Deterministic unit and loopback wire-protocol tests for {@link DesktopConsoleMirrorServer},
 * {@link DesktopTerminalLauncher}, and the extracted desktop bridge resources (RETRO-CARBON-17).
 */
public final class DesktopConsoleMirrorAndLauncherTest {

    private static final class FakeMirrorHost implements DesktopConsoleMirrorServer.MirrorSessionHost {
        final CopyOnWriteArrayList<BiConsumer<byte[], Boolean>> subscribers = new CopyOnWriteArrayList<>();
        final ByteArrayOutputStream receivedInput = new ByteArrayOutputStream();
        final AtomicInteger lastCols = new AtomicInteger(0);
        final AtomicInteger lastRows = new AtomicInteger(0);
        final AtomicReference<String> closedWindowSession = new AtomicReference<>("");
        final CountDownLatch windowClosedLatch = new CountDownLatch(1);
        final CountDownLatch inputLatch = new CountDownLatch(1);
        final CountDownLatch resizeLatch = new CountDownLatch(2);
        final AtomicInteger subscribeCount = new AtomicInteger(0);
        byte[] initialReplay = "INITIAL_SCROLLBACK\r\n".getBytes(StandardCharsets.UTF_8);

        @Override
        public boolean subscribeMirror(
                String sessionId, int maxReplayBytes, BiConsumer<byte[], Boolean> chunkConsumer) {
            if (!"sess-1".equals(sessionId)) {
                return false;
            }
            chunkConsumer.accept(initialReplay, Boolean.TRUE);
            subscribers.add(chunkConsumer);
            subscribeCount.incrementAndGet();
            return true;
        }

        @Override
        public void unsubscribeMirror(String sessionId, BiConsumer<byte[], Boolean> chunkConsumer) {
            subscribers.remove(chunkConsumer);
        }

        @Override
        public void sendInput(String sessionId, byte[] utf8Bytes) {
            synchronized (receivedInput) {
                receivedInput.writeBytes(utf8Bytes);
            }
            inputLatch.countDown();
        }

        @Override
        public void resizeSession(String sessionId, int cols, int rows) {
            lastCols.set(cols);
            lastRows.set(rows);
            resizeLatch.countDown();
        }

        @Override
        public void onDesktopWindowClosed(String sessionId) {
            closedWindowSession.set(sessionId);
            windowClosedLatch.countDown();
        }

        void emitLiveChunk(String text) {
            byte[] data = text.getBytes(StandardCharsets.UTF_8);
            for (BiConsumer<byte[], Boolean> sub : subscribers) {
                sub.accept(data, Boolean.FALSE);
            }
        }
    }

    @Test
    public void testMirrorServerTokenPermissionsReplayBidirectionalDataAndServerExit() throws Exception {
        Path tempDir = Files.createTempDirectory("chaosterm-mirror-test-");
        try {
            FakeMirrorHost host = new FakeMirrorHost();
            ServerRetrospectiveStore retro = ServerRetrospectiveStore.inMemory();
            try (DesktopConsoleMirrorServer server =
                    new DesktopConsoleMirrorServer(host, tempDir.resolve("tokens"), 65_536, 8, retro)) {
                Assertions.assertThat(server.boundLoopbackPort() > 0).isTrue();

                DesktopConsoleMirrorServer.AttachGrant grant = server.createAttachGrant("sess-1", true);
                Assertions.assertThat(Files.isRegularFile(grant.tokenFile())).isTrue();
                if (grant.tokenFile().getFileSystem().supportedFileAttributeViews().contains("posix")) {
                    Set<PosixFilePermission> perms = Files.getPosixFilePermissions(grant.tokenFile());
                    Assertions.assertThat(perms).isEqualTo(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
                }
                UserPrincipal dummyPrincipal = new UserPrincipal() {
                    @Override
                    public String getName() {
                        return "WORKSTATION\\Owner";
                    }
                };
                AclEntry acl = DesktopConsoleMirrorServer.buildOwnerOnlyAclEntry(dummyPrincipal, false);
                Assertions.assertThat(acl.principal().getName()).isEqualTo("WORKSTATION\\Owner");

                String tokenHex = Files.readString(grant.tokenFile(), StandardCharsets.US_ASCII).trim();
                Assertions.assertThat(tokenHex.length()).isEqualTo(64);

                // Wrong token must be rejected without consuming the valid grant
                try (Socket badSock = new Socket("127.0.0.1", server.boundLoopbackPort())) {
                    DataOutputStream badOut = new DataOutputStream(badSock.getOutputStream());
                    DataInputStream badIn = new DataInputStream(badSock.getInputStream());
                    badOut.write("CHAOSDM1".getBytes(StandardCharsets.US_ASCII));
                    badOut.write("0".repeat(64).getBytes(StandardCharsets.US_ASCII));
                    badOut.writeShort(100);
                    badOut.writeShort(30);
                    badOut.flush();
                    byte[] ack = new byte[10];
                    badIn.readFully(ack);
                    Assertions.assertThat(new String(ack, 0, 8, StandardCharsets.US_ASCII)).isEqualTo("CHAOSDOK");
                    Assertions.assertThat(ack[8]).isEqualTo((byte) 0x01);
                }

                // Valid handshake succeeds and deletes token file on server side too
                try (Socket sock = new Socket("127.0.0.1", server.boundLoopbackPort())) {
                    DataOutputStream out = new DataOutputStream(sock.getOutputStream());
                    DataInputStream in = new DataInputStream(sock.getInputStream());
                    out.write("CHAOSDM1".getBytes(StandardCharsets.US_ASCII));
                    out.write(tokenHex.getBytes(StandardCharsets.US_ASCII));
                    out.writeShort(132);
                    out.writeShort(42);
                    out.flush();

                    byte[] ack = new byte[10];
                    in.readFully(ack);
                    Assertions.assertThat(new String(ack, 0, 8, StandardCharsets.US_ASCII)).isEqualTo("CHAOSDOK");
                    Assertions.assertThat(ack[8]).isEqualTo((byte) 0x00);
                    Assertions.assertThat(Files.exists(grant.tokenFile())).as("%s", "Consumed token file must be deleted").isFalse();

                    // Replay attempt with the same token must be rejected
                    try (Socket replaySock = new Socket("127.0.0.1", server.boundLoopbackPort())) {
                        DataOutputStream rOut = new DataOutputStream(replaySock.getOutputStream());
                        DataInputStream rIn = new DataInputStream(replaySock.getInputStream());
                        rOut.write("CHAOSDM1".getBytes(StandardCharsets.US_ASCII));
                        rOut.write(tokenHex.getBytes(StandardCharsets.US_ASCII));
                        rOut.writeShort(80);
                        rOut.writeShort(24);
                        rOut.flush();
                        byte[] rAck = new byte[10];
                        rIn.readFully(rAck);
                        Assertions.assertThat(rAck[8]).isEqualTo((byte) 0x01);
                    }

                    // Read initial scrollback OP_DATA
                    Assertions.assertThat(in.readByte()).isEqualTo(DesktopConsoleMirrorServer.OP_DATA);
                    int rLen = in.readInt();
                    byte[] rBuf = new byte[rLen];
                    in.readFully(rBuf);
                    Assertions.assertThat(new String(rBuf, StandardCharsets.UTF_8)).isEqualTo("INITIAL_SCROLLBACK\r\n");

                    // Send client input & clamped resize + ping
                    byte[] kb = "echo hello\r".getBytes(StandardCharsets.UTF_8);
                    out.writeByte(DesktopConsoleMirrorServer.OP_DATA);
                    out.writeInt(kb.length);
                    out.write(kb);

                    out.writeByte(DesktopConsoleMirrorServer.OP_RESIZE);
                    out.writeInt(4);
                    out.writeShort(999);
                    out.writeShort(2);

                    out.writeByte(DesktopConsoleMirrorServer.OP_PING);
                    out.writeInt(4);
                    out.write(new byte[]{1, 2, 3, 4});
                    out.flush();

                    Assertions.assertThat(host.inputLatch.await(3, TimeUnit.SECONDS)).isTrue();
                    Assertions.assertThat(host.resizeLatch.await(3, TimeUnit.SECONDS)).isTrue();
                    Assertions.assertThat(host.receivedInput.toString(StandardCharsets.UTF_8)).isEqualTo("echo hello\r");
                    Assertions.assertThat(host.lastCols.get()).isEqualTo(240);
                    Assertions.assertThat(host.lastRows.get()).isEqualTo(5);

                    Assertions.assertThat(in.readByte()).isEqualTo(DesktopConsoleMirrorServer.OP_PONG);
                    Assertions.assertThat(in.readInt()).isEqualTo(4);
                    byte[] pongPayload = new byte[4];
                    in.readFully(pongPayload);
                    Assertions.assertThat(pongPayload).isEqualTo(new byte[]{1, 2, 3, 4});

                    // Live output followed by server-side exit(42) must NOT trigger onDesktopWindowClosed
                    host.emitLiveChunk("LIVE_LINE\r\n");
                    server.notifySessionExited("sess-1", 42);

                    Assertions.assertThat(in.readByte()).isEqualTo(DesktopConsoleMirrorServer.OP_DATA);
                    int liveLen = in.readInt();
                    byte[] liveBytes = new byte[liveLen];
                    in.readFully(liveBytes);
                    Assertions.assertThat(new String(liveBytes, StandardCharsets.UTF_8)).isEqualTo("LIVE_LINE\r\n");

                    Assertions.assertThat(in.readByte()).isEqualTo(DesktopConsoleMirrorServer.OP_EXIT);
                    Assertions.assertThat(in.readInt()).isEqualTo(4);
                    Assertions.assertThat(in.readInt()).isEqualTo(42);
                }

                Assertions.assertThat(host.windowClosedLatch.await(150, TimeUnit.MILLISECONDS)).isFalse();
                Assertions.assertThat(host.closedWindowSession.get()).isEqualTo("");
            }
        } finally {
            deleteRecursivelyQuietly(tempDir);
        }
    }

    @Test(groups = "posix-pty")
    public void testWindowCloseFromClientPosixAttachScriptAndPtySessionManagerMirror() throws Exception {
        Path tempDir = Files.createTempDirectory("chaosterm-mirror-close-");
        try {
            FakeMirrorHost host = new FakeMirrorHost();
            try (DesktopConsoleMirrorServer server =
                    new DesktopConsoleMirrorServer(host, tempDir.resolve("tokens"), 65_536, 4, null)) {

                DesktopConsoleMirrorServer.AttachGrant g1 = server.createAttachGrant("sess-1", true);
                String tok1 = Files.readString(g1.tokenFile(), StandardCharsets.US_ASCII).trim();
                try (Socket sock = new Socket("127.0.0.1", server.boundLoopbackPort())) {
                    DataOutputStream out = new DataOutputStream(sock.getOutputStream());
                    DataInputStream in = new DataInputStream(sock.getInputStream());
                    out.write("CHAOSDM1".getBytes(StandardCharsets.US_ASCII));
                    out.write(tok1.getBytes(StandardCharsets.US_ASCII));
                    out.writeShort(80);
                    out.writeShort(24);
                    out.flush();
                    byte[] ack = new byte[10];
                    in.readFully(ack);
                    Assertions.assertThat(ack[8]).isEqualTo((byte) 0x00);

                    out.writeByte(DesktopConsoleMirrorServer.OP_WINDOW_CLOSED);
                    out.writeInt(0);
                    out.flush();
                }
                Assertions.assertThat(host.windowClosedLatch.await(3, TimeUnit.SECONDS)).isTrue();
                Assertions.assertThat(host.closedWindowSession.get()).isEqualTo("sess-1");

                Path attachPy = tempDir.resolve("posix_desktop_attach.py");
                try (var inRes = PtySessionManager.class.getResourceAsStream(
                        PtySessionManager.POSIX_DESKTOP_ATTACH_RESOURCE)) {
                    Assertions.assertThat(inRes).isNotNull();
                    Files.write(attachPy, inRes.readAllBytes());
                }
                DesktopConsoleMirrorServer.AttachGrant g2 = server.createAttachGrant("sess-1", false);
                Assertions.assertThat(Files.exists(g2.tokenFile())).isTrue();

                ProcessBuilder pb = new ProcessBuilder(
                        PtySessionManager.resolvePython3BinaryPath(),
                        "-u",
                        attachPy.toString(),
                        Integer.toString(g2.loopbackPort()),
                        DesktopTerminalLauncher.sanitizeWindowTitle("Build #6"));
                pb.environment().put(DesktopTerminalLauncher.ENV_ATTACH_TOKEN_FILE, g2.tokenFile().toString());
                Process proc = pb.start();
                try {
                    TestWaitHelper.awaitConditionOrFail(
                            () -> !Files.exists(g2.tokenFile()),
                            3_000L,
                            20L,
                            "posix_desktop_attach.py must unlink token immediately");
                    TestWaitHelper.awaitConditionOrFail(
                            () -> host.subscribeCount.get() >= 2,
                            3_000L,
                            20L,
                            "posix_desktop_attach.py must complete CHAOSDM1 handshake and subscribe");
                    server.notifySessionExited("sess-1", 42);
                    Assertions.assertThat(proc.waitFor(4, TimeUnit.SECONDS)).isTrue();
                    Assertions.assertThat(proc.exitValue()).isEqualTo(42);
                    String stdout = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                    Assertions.assertThat(stdout.contains("INITIAL_SCROLLBACK")).isTrue();
                } finally {
                    proc.destroyForcibly();
                }
            }

            RuntimeDaemonConfig rt = new RuntimeDaemonConfig.Builder(Map.of())
                    .tmuxDiscovery(false).tmuxSocket(newIsolatedTestTmuxSocket())
                    .stateDir(tempDir.resolve("state"))
                    .hooksDir(tempDir.resolve("hooks"))
                    .desktopTerminal("headless")
                    .build();
            try (PtySessionManager mgr = new PtySessionManager(rt)) {
                SessionSummary summary = mgr.startSession(
                        "mirror-live", tempDir.toString(), 80, 24, "/bin/sh", "pty", true);
                Assertions.assertThat(summary.sessionId()).isNotNull();
                Assertions.assertThat(mgr.stopSession(summary.sessionId(), true)).isTrue();
            }
        } finally {
            deleteRecursivelyQuietly(tempDir);
        }
    }

    @Test
    public void testLauncherSanitizationWindowsSession0AndCrossOsArgvVectors() throws Exception {
        String hostile = "--flag & alpha | beta ; `gamma` $delta \"quote\" 'sq' %VAR% ^! (p) <t> \\ /\r\n";
        String safeTitle = DesktopTerminalLauncher.sanitizeWindowTitle(hostile);
        Assertions.assertThat(safeTitle.endsWith(DesktopTerminalLauncher.TITLE_SUFFIX)).isTrue();
        Assertions.assertThat(safeTitle.startsWith("-")).isFalse();
        for (char bad : "&|;^%!\"'`$<>()\\/\r\n".toCharArray()) {
            Assertions.assertThat(safeTitle.indexOf(bad)).as("%s", "Metacharacter leaked into title: " + bad).isEqualTo(-1);
        }

        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> DesktopTerminalLauncher.validateConfiguredDesktopTerminal("wt & custom")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> DesktopTerminalLauncher.validateConfiguredDesktopTerminal("--flag-injection")).actual();
        Assertions.assertThat(DesktopTerminalLauncher.validateConfiguredDesktopTerminal("WT.EXE")).isEqualTo("wt");
        Assertions.assertThat(DesktopTerminalLauncher.validateConfiguredDesktopTerminal("headless")).isEqualTo("headless");

        Assertions.assertThat(DesktopTerminalLauncher.isWindowsNonInteractiveSession0(
                Map.of("SESSIONNAME", "Services", "USERNAME", "svc"))).isTrue();
        Assertions.assertThat(DesktopTerminalLauncher.isWindowsNonInteractiveSession0(
                Map.of("USERNAME", "SYSTEM", "USERDOMAIN", "NT AUTHORITY"))).isTrue();
        Assertions.assertThat(DesktopTerminalLauncher.isWindowsNonInteractiveSession0(
                Map.of("SESSIONNAME", "Console", "USERNAME", "Developer"))).isFalse();
        Assertions.assertThat(DesktopTerminalLauncher.isWindowsNonInteractiveSession0(
                Map.of("SESSIONNAME", "RDP-Tcp#2", "USERNAME", "Developer"))).isFalse();

        Path s0Dir = Files.createTempDirectory("chaosterm-s0-retro-");
        try {
            ServerRetrospectiveStore retro = new ServerRetrospectiveStore(s0Dir);
            DesktopTerminalLauncher.launchWindowsMirrorInternal(
                    "Session0",
                    "/tmp",
                    new DesktopConsoleMirrorServer.AttachGrant("s0", 12345, Path.of("/tmp/fake.tok"), 999999L),
                    Path.of("/tmp/windows_desktop_attach.ps1"),
                    "",
                    Map.of("SESSIONNAME", "Services"),
                    retro);
            Assertions.assertThat(Files.readString(retro.activeLogPath(), StandardCharsets.UTF_8).contains("WIN_SESSION0_HEADLESS")).isTrue();
        } finally {
            deleteRecursivelyQuietly(s0Dir);
        }

        Assertions.assertThat(DesktopTerminalLauncher.probeCapability(
                                "", "Windows 11", Map.of("SESSIONNAME", "Services"))
                        .desktopGuiMode()).isEqualTo(DesktopTerminalLauncher.MODE_HEADLESS_ONLY);
        Assertions.assertThat(DesktopTerminalLauncher.probeCapability(
                                "wt", "Windows 11", Map.of("SESSIONNAME", "Console"))
                        .desktopGuiMode()).isEqualTo(DesktopTerminalLauncher.MODE_WINDOWS_WT);
        Assertions.assertThat(DesktopTerminalLauncher.probeCapability(
                                "conhost", "Windows 11", Map.of("SESSIONNAME", "Console"))
                        .desktopGuiMode()).isEqualTo(DesktopTerminalLauncher.MODE_WINDOWS_CONHOST);
        Assertions.assertThat(DesktopTerminalLauncher.probeCapability(
                                "", "Mac OS X", Map.of("TERM_PROGRAM", "Apple_Terminal"))
                        .desktopGuiMode()).isEqualTo(DesktopTerminalLauncher.MODE_MACOS_OSASCRIPT);
        Assertions.assertThat(DesktopTerminalLauncher.probeCapability(
                                "headless", "Linux", Map.of("DISPLAY", ":0"))
                        .desktopGuiMode()).isEqualTo(DesktopTerminalLauncher.MODE_HEADLESS_ONLY);

        Path fakePs1 = Path.of("C:\\state\\bridges\\windows_desktop_attach.ps1");
        List<List<String>> winCmds = DesktopTerminalLauncher.buildWindowsLaunchCandidates(
                safeTitle,
                "C:\\workspace",
                fakePs1,
                54321,
                "wt",
                Map.of("SESSIONNAME", "Console"));
        Assertions.assertThat(winCmds.isEmpty()).isFalse();
        Assertions.assertThat(winCmds.get(0).get(0)).isEqualTo("wt.exe");
        for (List<String> argv : winCmds) {
            String joined = String.join(" ", argv);
            Assertions.assertThat(joined.contains("CHAOS_DESKTOP_ATTACH_TOKEN_FILE")).isFalse();
            Assertions.assertThat(joined.contains(".tok")).isFalse();
        }

        Path macScript = Path.of("/tmp/macos-launch-1.sh");
        List<String> osaTerm = DesktopTerminalLauncher.buildMacOsOsascriptCommand(false, macScript);
        Assertions.assertThat(osaTerm.get(0)).isEqualTo("/usr/bin/osascript");
        Assertions.assertThat(osaTerm.contains("on run argv")).isTrue();
        Assertions.assertThat(osaTerm.get(osaTerm.size() - 2)).isEqualTo("--");
        Assertions.assertThat(osaTerm.get(osaTerm.size() - 1)).isEqualTo(macScript.toString());

        Assertions.assertThat(PtySessionManager.windowsConptyBridgeResourceSha256().length()).isEqualTo(64);
        Assertions.assertThat(PtySessionManager.windowsDesktopAttachResourceSha256().length()).isEqualTo(64);
        Assertions.assertThat(PtySessionManager.posixDesktopAttachResourceSha256().length()).isEqualTo(64);
    }

    @Test
    public void testMirrorZeroInlineJsCspAndBytePinnedAssets() {
        Assertions.assertThat(DesktopConsoleMirrorServer.STRICT_MIRROR_CSP.contains("script-src 'self'")).isTrue();
        Assertions.assertThat(DesktopConsoleMirrorServer.STRICT_MIRROR_CSP.contains("unsafe-inline")).isFalse();
        Assertions.assertThat(DesktopConsoleMirrorServer.STRICT_MIRROR_CSP.contains("unsafe-eval")).isFalse();
        Assertions.assertThat(DesktopConsoleMirrorServer.STRICT_MIRROR_SECURITY_HEADERS.get("Content-Security-Policy")).isEqualTo(DesktopConsoleMirrorServer.STRICT_MIRROR_CSP);
        Assertions.assertThat(DesktopConsoleMirrorServer.STRICT_MIRROR_SECURITY_HEADERS.get("X-Content-Type-Options")).isEqualTo("nosniff");

        // Clean external-only HTML passes
        DesktopConsoleMirrorServer.assertZeroInlineJsHtml(
                "<!doctype html><html><head><script src=\"/assets/mirror.js\"></script></head><body>OK</body></html>");

        // Inline script, on* attribute, quoted '>' bypass, entity/tab obfuscation, srcdoc, script body fail closed
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<script>alert(1)</script>")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<script src=\"/m.js\">alert(1)</script>")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<button onclick=\"run()\">Go</button>")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<img alt=\">\" onclick=\"alert(1)\">")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<a href=\"javascript:void(0)\">x</a>")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<a href=\"&#106;ava&#x09;script:alert(1)\">x</a>")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<iframe srcdoc=\"&lt;script&gt;1&lt;/script&gt;\"></iframe>")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<button formaction=\"vbscript:msgbox(1)\">x</button>")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<!--><script>alert(1)</script><!-- -->")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<!---><script>alert(1)</script><!-- -->")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<!-- x --!><script>alert(1)</script><!-- -->")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<a href=\"&#00000000000106;avascript:alert(1)\">x</a>")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<script src=\"/a.js\"/>alert(1)</script>")).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> DesktopConsoleMirrorServer.assertZeroInlineJsHtml("<script src=\"\" src=\"/safe.js\">alert(1)</script>")).actual();

        // Constant-time byte-pinned asset verification
        byte[] asset = "console.log('pinned');".getBytes(StandardCharsets.UTF_8);
        String pin = DesktopConsoleMirrorServer.sha256PinAsset(asset);
        Assertions.assertThat(pin.length()).isEqualTo(64);
        Assertions.assertThat(DesktopConsoleMirrorServer.verifyBytePinnedAsset(asset, pin)).isTrue();
        Assertions.assertThat(DesktopConsoleMirrorServer.verifyBytePinnedAsset("tampered".getBytes(StandardCharsets.UTF_8), pin)).isFalse();
        Assertions.assertThat(DesktopConsoleMirrorServer.verifyBytePinnedAsset(asset, "not-a-sha")).isFalse();
    }


    @Test
    public void testQuickTunnelExtractorIgnoresApiTrycloudflareAndGuiLauncherPreventsSigpipe() throws Exception {
        Assertions.assertThat(ChaosDaemonMain.extractQuickTunnelWssUrl(
                "2026-12-15T15:22:30Z INF Requesting new quick Tunnel on https://api.trycloudflare.com").isEmpty()).isTrue();
        Assertions.assertThat(ChaosDaemonMain.extractQuickTunnelWssUrl(
                "2026-12-15T15:22:36Z ERR failed to request quick Tunnel: Post \"https://api.trycloudflare.com/tunnel\": context deadline exceeded").isEmpty()).isTrue();
        Assertions.assertThat(ChaosDaemonMain.extractQuickTunnelWssUrl(
                        "2026-12-15T15:56:11Z INF |  https://link-revolutionary-knee-waters.trycloudflare.com  |").orElse("")).isEqualTo("wss://link-revolutionary-knee-waters.trycloudflare.com");

        Map<String, String> parsedEnv = DesktopTerminalLauncher.parseSystemdShowEnvironmentOutput(
                "DISPLAY=:0\nDBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus\nXAUTHORITY=/home/dev/.Xauthority\nUNSAFE=ignored\n");
        Assertions.assertThat(parsedEnv.get("DISPLAY")).isEqualTo(":0");
        Assertions.assertThat(parsedEnv.get("DBUS_SESSION_BUS_ADDRESS")).isEqualTo("unix:path=/run/user/1000/bus");
        Assertions.assertThat(parsedEnv.get("XAUTHORITY")).isEqualTo("/home/dev/.Xauthority");
        Assertions.assertThat(parsedEnv.containsKey("UNSAFE")).isFalse();

        ProcessBuilder pbCheck = new ProcessBuilder("echo", "ok");
        DesktopTerminalLauncher.configureDetachedGuiProcessIo(pbCheck, PtySessionManager.isWindowsHost());
        Assertions.assertThat(pbCheck.redirectOutput()).isEqualTo(ProcessBuilder.Redirect.DISCARD);
        Assertions.assertThat(pbCheck.redirectError()).isEqualTo(ProcessBuilder.Redirect.DISCARD);
        Assertions.assertThat(pbCheck.redirectErrorStream()).isFalse();

        if (!PtySessionManager.isWindowsHost()) {
            Path markerDir = Files.createTempDirectory("chaosterm-sigpipe-detach-");
            try {
                Path markerFile = markerDir.resolve("survived.txt");
                List<String> rawCmd = List.of(
                        PtySessionManager.resolvePython3BinaryPath(),
                        "-c",
                        "import pathlib,sys; "
                                + "sys.stdout.write('A'*131072); sys.stdout.flush(); "
                                + "sys.stderr.write('B'*131072); sys.stderr.flush(); "
                                + "pathlib.Path(sys.argv[1]).write_text('OK', encoding='utf-8')",
                        markerFile.toString());
                List<String> detachedCmd = DesktopTerminalLauncher.wrapPosixDetachedSessionCommand(rawCmd);
                ProcessBuilder pb = new ProcessBuilder(detachedCmd);
                DesktopTerminalLauncher.configureDetachedGuiProcessIo(pb, false);
                Process child = pb.start();
                Assertions.assertThat(child.waitFor(5, TimeUnit.SECONDS)).isTrue();
                Assertions.assertThat(child.exitValue()).isEqualTo(0);
                Assertions.assertThat(Files.readString(markerFile, StandardCharsets.UTF_8)).isEqualTo("OK");
            } finally {
                deleteRecursivelyQuietly(markerDir);
            }
        }
    }

    private static void deleteRecursivelyQuietly(Path root) {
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

    private static final java.util.Set<String> TRACKED_TEST_TMUX_SOCKETS =
            java.util.concurrent.ConcurrentHashMap.newKeySet();

    private static String newIsolatedTestTmuxSocket() {
        String s = "chaosterm-test-" + java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        TRACKED_TEST_TMUX_SOCKETS.add(s);
        return s;
    }

    @org.testng.annotations.AfterMethod(alwaysRun = true)
    public void cleanupIsolatedTestTmuxSocketsAfterMethod() {
        for (String sock : TRACKED_TEST_TMUX_SOCKETS) {
            if (sock != null && !sock.isBlank()) {
                try {
                    new ProcessBuilder(PtySessionManager.resolveTmuxBinaryPath(), "-L", sock, "kill-server")
                            .redirectErrorStream(true)
                            .start()
                            .waitFor(2, java.util.concurrent.TimeUnit.SECONDS);
                } catch (Exception ignored) {
                }
            }
        }
        TRACKED_TEST_TMUX_SOCKETS.clear();
    }
}
