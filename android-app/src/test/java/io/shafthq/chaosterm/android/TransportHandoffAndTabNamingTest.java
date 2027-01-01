package io.shafthq.chaosterm.android;

import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class TransportHandoffAndTabNamingTest {

    private static Path resolveAndroidMainFile(String simpleName) {
        Path[] candidates =
                new Path[] {
                    Path.of("android-app/src/main/java/io/shafthq/chaosterm/android", simpleName),
                    Path.of("src/main/java/io/shafthq/chaosterm/android", simpleName),
                    Path.of("../android-app/src/main/java/io/shafthq/chaosterm/android", simpleName)
                };
        for (Path c : candidates) {
            if (Files.isRegularFile(c)) {
                return c;
            }
        }
        throw new IllegalStateException("Could not locate " + simpleName);
    }

    @Test
    public void testOffloadBlockingSocketCloseNeverStallsCallerThread() throws Exception {
        CountDownLatch closeEntered = new CountDownLatch(1);
        CountDownLatch releaseClose = new CountDownLatch(1);
        Socket stallingSocket =
                new Socket() {
                    @Override
                    public synchronized void close() throws IOException {
                        closeEntered.countDown();
                        try {
                            releaseClose.await(5, TimeUnit.SECONDS);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                    }
                };

        ExecutorService closeExec = Executors.newSingleThreadExecutor();
        try {
            long startNs = System.nanoTime();
            MtlsWsClient.offloadBlockingSocketClose(closeExec, stallingSocket, null);
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs);

            Assertions.assertThat(elapsedMs)
                    .as("Caller thread must return immediately without waiting for TLS close_notify")
                    .isLessThan(200L);
            Assertions.assertThat(closeEntered.await(2, TimeUnit.SECONDS)).isTrue();
        } finally {
            releaseClose.countDown();
            closeExec.shutdownNow();
        }
    }

    @Test
    public void testUniqueQuickTerminalTitleExcludesLocalShellReusesGapsAndPreventsTerm2Collision() {
        TerminalSessionModel local1 =
                new TerminalSessionModel("local:1", "Local Shell", "SH", "/data", "sh", true, 0, false, 53, 33);
        Assertions.assertThat(MainActivity.nextUniqueQuickTerminalTitle(List.of(local1)))
                .as("Local Shell must not inflate remote quick-terminal numbering to term-2")
                .isEqualTo("term-1");

        TerminalSessionModel existingTerm2 =
                new TerminalSessionModel(
                        "caf9ef7f-26e7-48f5-8d43-7eb7876f6108",
                        "term-2 \u00B7 bash \u2014 operator",
                        "headed",
                        "~",
                        "bash",
                        true,
                        0,
                        false,
                        53,
                        33);
        // If term-2 is the sole surviving tab after restart, lowest unused is term-1 (never duplicate term-2).
        Assertions.assertThat(MainActivity.nextUniqueQuickTerminalTitle(List.of(existingTerm2)))
                .isEqualTo("term-1");

        TerminalSessionModel existingTerm1 =
                new TerminalSessionModel("sid-1", "term-1", "headed", "~", "bash", true, 0, false, 53, 33);
        Assertions.assertThat(
                        MainActivity.nextUniqueQuickTerminalTitle(
                                List.of(local1, existingTerm1, existingTerm2)))
                .isEqualTo("term-3");
    }

    @Test
    public void testIdempotentHostProfileTupleAndInFlightNetworkHandleGuard() {
        ServerProfileStore.HostProfile p1 =
                new ServerProfileStore.HostProfile(
                        "prof-ws-alpha",
                        "workstation-alpha",
                        ServerProfileStore.OS_LINUX,
                        "198.51.100.10",
                        9443,
                        "https://relay.example.invalid",
                        "a".repeat(64),
                        "",
                        1000L);
        ServerProfileStore.HostProfile p1Copy =
                new ServerProfileStore.HostProfile(
                        "prof-ws-alpha",
                        "workstation-renamed",
                        ServerProfileStore.OS_LINUX,
                        "198.51.100.10",
                        9443,
                        "https://relay.example.invalid",
                        "a".repeat(64),
                        "",
                        2000L);
        ServerProfileStore.HostProfile p2DifferentEndpoint =
                new ServerProfileStore.HostProfile(
                        "prof-ws-alpha",
                        "workstation-alpha",
                        ServerProfileStore.OS_LINUX,
                        "198.51.100.10",
                        9443,
                        "https://new-tunnel.example.invalid",
                        "a".repeat(64),
                        "",
                        3000L);

        Assertions.assertThat(MtlsWsClient.isSameActiveEndpointTuple(p1, p1Copy)).isTrue();
        Assertions.assertThat(MtlsWsClient.isSameActiveEndpointTuple(p1, p2DifferentEndpoint))
                .isFalse();

        // Handshake already started on incoming network handle 99L must not be torn down.
        Assertions.assertThat(
                        TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                                42L, 99L, false, true, 99L))
                .isFalse();
        // Handshake stuck on old network handle 42L while 99L validates MUST fail over immediately.
        Assertions.assertThat(
                        TerminalWatchController.shouldReconnectOnValidatedNetworkCallback(
                                42L, 99L, false, true, 42L))
                .isTrue();
    }

    @Test
    public void testDedupedProtocolErrorCausalOfflineOrderingAndOnPausePrePromotionSourceGuards()
            throws Exception {
        String mainSrc =
                Files.readString(resolveAndroidMainFile("MainActivity.java"), StandardCharsets.UTF_8);
        Assertions.assertThat(mainSrc.contains("watchController.onActivityPaused();")).isTrue();
        Assertions.assertThat(
                        mainSrc.contains(
                                "if (attempt == 1 && watchController == null) {\n"
                                        + "            DiagnosticRetrospectiveStore.recordEvent(this, \"ws_offline\", reason);"))
                .isTrue();
        int protoIdx = mainSrc.indexOf("public void onProtocolError(");
        Assertions.assertThat(protoIdx).isGreaterThan(0);
        Assertions.assertThat(
                        mainSrc.substring(protoIdx, protoIdx + 320)
                                .contains("if (watchController == null)"))
                .isTrue();

        String ctrlSrc =
                Files.readString(
                        resolveAndroidMainFile("TerminalWatchController.java"),
                        StandardCharsets.UTF_8);
        int offMethod = ctrlSrc.indexOf("public void onOfflineReconnecting(");
        int wsOfflineIdx = ctrlSrc.indexOf("\"ws_offline\"", offMethod);
        int wsReconnectIdx = ctrlSrc.indexOf("\"ws_reconnect\"", offMethod);
        Assertions.assertThat(wsOfflineIdx).isGreaterThan(offMethod);
        Assertions.assertThat(wsReconnectIdx)
                .as("ws_offline must be recorded strictly before ws_reconnect")
                .isGreaterThan(wsOfflineIdx);
    }
}
