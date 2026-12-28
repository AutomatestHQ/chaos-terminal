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
import org.assertj.core.api.Assertions;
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
            Assertions.assertThat(loaded.isPresent()).isTrue();
            Assertions.assertThat(loaded.get().pid()).isEqualTo(selfPid);
            Assertions.assertThat(loaded.get().relayPort()).isEqualTo(9444);
            Assertions.assertThat(loaded.get().metricsPort()).isEqualTo(metricsPort);
            Assertions.assertThat(loaded.get().hasToken()).isFalse();
            Assertions.assertThat(loaded.get().wssUrl()).isEqualTo(wss);

            HttpClient client =
                    HttpClient.newBuilder()
                            .connectTimeout(Duration.ofSeconds(2))
                            .followRedirects(HttpClient.Redirect.NEVER)
                            .build();

            // Healthy live sidecar with matching relayPort & /ready == 200 is adopted cleanly
            Optional<ChaosDaemonMain.AdoptedCloudflaredTunnel> adopted =
                    ChaosDaemonMain.tryAdoptPersistedCloudflaredTunnel(
                            stateDir, 9444, false, client, cmd -> true);
            Assertions.assertThat(adopted.isPresent()).isTrue();
            Assertions.assertThat(adopted.get().handle().pid()).isEqualTo(selfPid);
            Assertions.assertThat(adopted.get().state().wssUrl()).isEqualTo(wss);

            // Mismatched relayPort or command predicate or unhealthy /ready (503) is rejected
            Assertions.assertThat(ChaosDaemonMain.tryAdoptPersistedCloudflaredTunnel(
                                    stateDir, 9445, false, client, cmd -> true)
                            .isEmpty()).isTrue();
            Assertions.assertThat(ChaosDaemonMain.tryAdoptPersistedCloudflaredTunnel(
                                    stateDir, 9444, false, client, cmd -> false)
                            .isEmpty()).isTrue();
            readyStatus.set(503);
            Assertions.assertThat(ChaosDaemonMain.tryAdoptPersistedCloudflaredTunnel(
                                    stateDir, 9444, false, client, cmd -> true)
                            .isEmpty()).isTrue();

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
            Assertions.assertThat(ready).isTrue();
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
        Assertions.assertThat(lines.size()).isEqualTo(1);

        Files.writeString(
                logFile,
                Files.readString(logFile, StandardCharsets.UTF_8) + "flare.com  |\n",
                StandardCharsets.UTF_8);
        long off2 = ChaosDaemonMain.drainNewTunnelLogLines(logFile, off1, partial, lines::add);
        Assertions.assertThat(off2 > off1).isTrue();
        Assertions.assertThat(lines.size()).isEqualTo(2);
        Assertions.assertThat(ChaosDaemonMain.extractQuickTunnelWssUrl(lines.get(1)).orElse("")).isEqualTo("wss://shark-connect-facing-harry.trycloudflare.com");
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
        Assertions.assertThat(proc.waitFor()).isEqualTo(0);
        Assertions.assertThat(Files.readString(log, StandardCharsets.UTF_8).contains("tunnel-ok")).isTrue();
    }
}
