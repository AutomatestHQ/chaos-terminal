package io.shafthq.chaosterm.server;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class ChaosDaemonTunnelAdoptionTest {

    @Test
    public void persistedTunnelStateRoundTripsAndAdoptsHealthyLiveSidecar() throws Exception {
        Path stateDir = Files.createTempDirectory("chaosterm-tunnel-adopt-");
        HttpServer metricsSrv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger readyStatus = new AtomicInteger(200);
        AtomicInteger flipAfterCalls = new AtomicInteger(0);
        metricsSrv.createContext(
                "/ready",
                exchange -> {
                    int remaining = flipAfterCalls.get();
                    if (remaining > 0 && flipAfterCalls.decrementAndGet() == 0) {
                        readyStatus.set(200);
                    }
                    int code = readyStatus.get();
                    exchange.sendResponseHeaders(code, -1);
                    exchange.close();
                });
        metricsSrv.start();
        try {
            int metricsPort = metricsSrv.getAddress().getPort();
            long selfPid = ProcessHandle.current().pid();
            String wss = "wss://bean-tion-wish-though.trycloudflare.com";

            ChaosDaemonMain.writePersistedTunnelStateQuietly(
                    stateDir,
                    new ChaosDaemonMain.PersistedTunnelState(
                            selfPid, 9444, metricsPort, false, wss));

            Optional<ChaosDaemonMain.PersistedTunnelState> loaded =
                    ChaosDaemonMain.readPersistedTunnelStateQuietly(stateDir);
            Assert.assertTrue(loaded.isPresent());
            Assert.assertEquals(loaded.get().pid(), selfPid);
            Assert.assertEquals(loaded.get().relayPort(), 9444);
            Assert.assertEquals(loaded.get().metricsPort(), metricsPort);
            Assert.assertFalse(loaded.get().hasToken());
            Assert.assertEquals(loaded.get().wssUrl(), wss);

            HttpClient client =
                    HttpClient.newBuilder()
                            .connectTimeout(Duration.ofSeconds(2))
                            .followRedirects(HttpClient.Redirect.NEVER)
                            .build();

            // Healthy live sidecar with matching relayPort & /ready == 200 is adopted cleanly
            Optional<ChaosDaemonMain.AdoptedCloudflaredTunnel> adopted =
                    ChaosDaemonMain.tryAdoptPersistedCloudflaredTunnel(
                            stateDir, 9444, false, client, cmd -> true);
            Assert.assertTrue(adopted.isPresent());
            Assert.assertEquals(adopted.get().handle().pid(), selfPid);
            Assert.assertEquals(adopted.get().state().wssUrl(), wss);

            // Mismatched relayPort or command predicate or unhealthy /ready (503) is rejected
            Assert.assertTrue(
                    ChaosDaemonMain.tryAdoptPersistedCloudflaredTunnel(
                                    stateDir, 9445, false, client, cmd -> true)
                            .isEmpty());
            Assert.assertTrue(
                    ChaosDaemonMain.tryAdoptPersistedCloudflaredTunnel(
                                    stateDir, 9444, false, client, cmd -> false)
                            .isEmpty());
            readyStatus.set(503);
            Assert.assertTrue(
                    ChaosDaemonMain.tryAdoptPersistedCloudflaredTunnel(
                                    stateDir, 9444, false, client, cmd -> true)
                            .isEmpty());

            // Readiness gate polls /ready until the second probe flips 503 -> 200
            flipAfterCalls.set(2);
            boolean ready =
                    ChaosDaemonMain.awaitQuickTunnelEdgeAndDnsReady(
                            client,
                            URI.create("http://127.0.0.1:" + metricsPort + "/ready"),
                            "wss://localhost",
                            ProcessHandle.current(),
                            new AtomicBoolean(false),
                            3_000L);
            Assert.assertTrue(ready);
        } finally {
            metricsSrv.stop(0);
        }
    }

    @Test
    public void drainNewTunnelLogLinesExtractsIncrementalQuickTunnelUrls() throws Exception {
        Path logFile = Files.createTempFile("chaosterm-cf-log-", ".log");
        StringBuilder partial = new StringBuilder();
        List<String> lines = new ArrayList<>();

        Files.writeString(
                logFile,
                "INF Requesting new quick Tunnel on trycloudflare.com...\n"
                        + "INF |  https://shark-connect-facing-harry.trycloud",
                StandardCharsets.UTF_8);
        long off1 = ChaosDaemonMain.drainNewTunnelLogLines(logFile, 0L, partial, lines::add);
        Assert.assertEquals(lines.size(), 1);

        Files.writeString(
                logFile,
                Files.readString(logFile, StandardCharsets.UTF_8) + "flare.com  |\n",
                StandardCharsets.UTF_8);
        long off2 = ChaosDaemonMain.drainNewTunnelLogLines(logFile, off1, partial, lines::add);
        Assert.assertTrue(off2 > off1);
        Assert.assertEquals(lines.size(), 2);
        Assert.assertEquals(
                ChaosDaemonMain.extractQuickTunnelWssUrl(lines.get(1)).orElse(""),
                "wss://shark-connect-facing-harry.trycloudflare.com");
    }

    private static String resolveWindowsCmdExe() {
        String sysRoot = System.getenv("SystemRoot");
        if (sysRoot != null && !sysRoot.isBlank()) {
            Path candidate = Path.of(sysRoot.trim(), "System32", "cmd.exe").normalize();
            if (candidate.isAbsolute()
                    && Files.isRegularFile(candidate, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                return candidate.toString();
            }
        }
        String comSpec = System.getenv("ComSpec");
        if (comSpec != null && !comSpec.isBlank()) {
            Path candidate = Path.of(comSpec.trim()).normalize();
            if (candidate.isAbsolute()
                    && Files.isRegularFile(candidate, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                return candidate.toString();
            }
        }
        return "C:\\Windows\\System32\\cmd.exe";
    }

    @Test
    public void detachedTunnelIoUsesReadableNullDeviceAndCapturesOutput() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-cf-io-");
        Path log = ChaosDaemonMain.prepareOwnerOnlyTunnelLogFile(tmp);
        boolean isWin = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");
        ProcessBuilder pb = isWin
                ? new ProcessBuilder(resolveWindowsCmdExe(), "/c", "echo tunnel-ok")
                : new ProcessBuilder("/bin/sh", "-c", "cat; echo tunnel-ok");
        ChaosDaemonMain.configureDetachedTunnelIo(pb, log);
        Process proc = pb.start();
        org.testng.Assert.assertEquals(proc.waitFor(), 0);
        org.testng.Assert.assertTrue(Files.readString(log, StandardCharsets.UTF_8).contains("tunnel-ok"));
    }
}
