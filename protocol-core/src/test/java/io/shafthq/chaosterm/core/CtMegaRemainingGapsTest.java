package io.shafthq.chaosterm.core;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class CtMegaRemainingGapsTest {

    @Test
    public void pooledCompressedScrollbackRoundTripAndDualCap() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(40, 8, 2_000);
        buf.setMaxScrollbackBytes(PageChunk.MOBILE_MAX_SCROLLBACK_BYTES);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 400; i++) {
            sb.append("LINE-").append(i).append('\n');
        }
        buf.appendAnsi(sb.toString());
        List<AnsiTerminalBuffer.StyledLine> before = buf.snapshotLines(false);
        Assertions.assertThat(before.size() > PageChunk.LINES_PER_PAGE).as("%s", "need a full page").isTrue();
        buf.compressInactiveScrollback();
        Assertions.assertThat(buf.scrollbackCompressed()).isTrue();
        List<AnsiTerminalBuffer.StyledLine> during = buf.snapshotLines(false);
        Assertions.assertThat(plain(during)).isEqualTo(plain(before));
        Assertions.assertThat(buf.scrollbackCompressed()).isFalse();
        buf.compressInactiveScrollback();
        buf.expandScrollback();
        Assertions.assertThat(buf.scrollbackCompressed()).isFalse();
        Assertions.assertThat(plain(buf.snapshotLines(false))).isEqualTo(plain(before));

        AnsiTerminalBuffer capped = new AnsiTerminalBuffer(20, 6, 2_000);
        capped.setMaxScrollbackBytes(64 * 1024);
        StringBuilder flood = new StringBuilder();
        for (int i = 0; i < 800; i++) {
            flood.append("CAP-").append(i).append("-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n");
        }
        capped.appendAnsi(flood.toString());
        Assertions.assertThat(capped.snapshotLines(false).size() <= 2_000 + 6).isTrue();
        int cappedBytes = 0;
        List<AnsiTerminalBuffer.StyledLine> cappedSnap = capped.snapshotLines(false);
        for (int i = 0; i < cappedSnap.size(); i++) {
            cappedBytes += PageChunk.estimateLineBytes(cappedSnap.get(i));
        }
        Assertions.assertThat(cappedBytes <= 64 * 1024 + (6 * 256)).as("%s", "byte cap must evict history").isTrue();
    }

    @Test
    public void historyKeepsMaxLinesAfterOverflow() throws Exception {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(20, 4, 5);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 20; i++) {
            sb.append("HIST-").append(i).append('\n');
        }
        buf.appendAnsi(sb.toString());
        Assertions.assertThat(historySize(buf)).as("%s", "history must keep maxLines after overflow").isEqualTo(5);
    }

    @Test
    public void historyOversizedPagesAreNotReturnedToThePool() {
        assertOversizedHistoryPagesNotReturnedToPool();
    }

    @Test
    public void oversizedHistoryCheckStaysDeterministicWithConcurrentPoolActivity() throws Exception {
        AtomicBoolean running = new AtomicBoolean(true);
        AtomicInteger noiseCycles = new AtomicInteger(0);
        AtomicReference<Throwable> workerError = new AtomicReference<>();
        CountDownLatch firstCycle = new CountDownLatch(1);
        Thread noise =
                new Thread(
                        () -> {
                            try {
                                while (running.get()) {
                                    PageChunk c = PageChunk.acquire();
                                    PageChunk.release(c);
                                    if (noiseCycles.incrementAndGet() == 1) {
                                        firstCycle.countDown();
                                    }
                                }
                            } catch (Throwable t) {
                                workerError.compareAndSet(null, t);
                                firstCycle.countDown();
                            }
                        },
                        "pagechunk-pool-noise");
        noise.setDaemon(true);
        noise.start();
        try {
            Assertions.assertThat(firstCycle.await(5, TimeUnit.SECONDS)).isTrue();
            for (int i = 0; i < 5; i++) {
                assertOversizedHistoryPagesNotReturnedToPool();
            }
        } finally {
            running.set(false);
            noise.join(5_000L);
        }
        Assertions.assertThat(noise.isAlive()).as("%s", "noise worker must stop cleanly").isFalse();
        Assertions.assertThat(noiseCycles.get()).isGreaterThanOrEqualTo(1);
        Assertions.assertThat(workerError.get()).isNull();
    }

    private static void assertOversizedHistoryPagesNotReturnedToPool() {
        // Lock ordering is PageChunk.class -> local AnsiTerminalBuffer (unreachable elsewhere),
        // making drain/verify/restore atomic with respect to all static PageChunk pool methods.
        synchronized (PageChunk.class) {
            java.util.ArrayList<PageChunk> held = new java.util.ArrayList<PageChunk>();
            while (PageChunk.pooledCount() > 0) {
                held.add(PageChunk.acquire());
            }
            try {
                AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 8, 2_000);
                StringBuilder cell = new StringBuilder();
                cell.append('y');
                for (int m = 0; m < 32; m++) {
                    cell.append('\u0301');
                }
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < 700; i++) {
                    for (int c = 0; c < 80; c++) {
                        sb.append(cell);
                    }
                    sb.append('\n');
                }
                buf.appendAnsi(sb.toString());
                buf.clear();
                Assertions.assertThat(PageChunk.pooledCount())
                        .as("%s", "oversized history pages must not return to the pool")
                        .isEqualTo(0);
            } finally {
                for (int i = 0; i < held.size(); i++) {
                    PageChunk.release(held.get(i));
                }
            }
        }
    }

    private static int historySize(AnsiTerminalBuffer buf) throws Exception {
        java.lang.reflect.Field field = AnsiTerminalBuffer.class.getDeclaredField("historyLines");
        field.setAccessible(true);
        Object ring = field.get(buf);
        java.lang.reflect.Method size = ring.getClass().getDeclaredMethod("size");
        size.setAccessible(true);
        return ((Integer) size.invoke(ring)).intValue();
    }

    @Test
    public void streamingLeaseHudFormatsTtlAndDenialWithoutSigwinch() {
        Assertions.assertThat(StreamingLeaseHud.format(12_000L, "")).isEqualTo("Lease 12s");
        Assertions.assertThat(StreamingLeaseHud.format(0L, StreamingLeaseHud.LAYER_LEASE_POLICY)).isEqualTo("Lease denied · LEASE_POLICY");
        Assertions.assertThat(StreamingLeaseHud.format(5_000L, StreamingLeaseHud.LAYER_PERIMETER_TRANSPORT)).isEqualTo("Lease denied · PERIMETER_TRANSPORT");
        Assertions.assertThat(StreamingLeaseHud.format(5_000L, StreamingLeaseHud.LAYER_CONTENT_SCANNER)).isEqualTo("Lease denied · CONTENT_SCANNER");
        Assertions.assertThat(StreamingLeaseHud.emitsSigwinch()).isFalse();
        WsEnvelope lease = WsEnvelope.streamingLease(9_000L, "");
        Assertions.assertThat(lease.type()).isEqualTo(WsEnvelope.TYPE_STREAMING_LEASE);
        Assertions.assertThat(lease.data()).isEqualTo("9000");
        WsEnvelope resolved = WsEnvelope.interruptResolved("int-1", "approve");
        Assertions.assertThat(resolved.type()).isEqualTo(WsEnvelope.TYPE_INTERRUPT_RESOLVED);
        Assertions.assertThat(resolved.data()).isEqualTo("int-1");
        Assertions.assertThat(resolved.message()).isEqualTo("approve");
    }

    @Test
    public void dpopNonceClaimAndRelayHopRetriesOnce() throws Exception {
        DpopProofBuilder builder = new DpopProofBuilder();
        String withNonce =
                builder.signingInput("POST", "https://relay.example/hop", 1_700_000_000L, "jti-1", "ath", "n-1");
        String payload = new String(
                java.util.Base64.getUrlDecoder().decode(withNonce.substring(withNonce.indexOf('.') + 1)),
                StandardCharsets.UTF_8);
        Assertions.assertThat(payload.contains("\"nonce\":\"n-1\"")).as("%s", payload).isTrue();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger hits = new AtomicInteger();
        AtomicReference<String> secondNonce = new AtomicReference<>("");
        server.createContext(
                "/hop",
                exchange -> {
                    int n = hits.incrementAndGet();
                    String proof = exchange.getRequestHeaders().getFirst("DPoP");
                    if (n == 1) {
                        exchange.getResponseHeaders().add("DPoP-Nonce", "server-nonce");
                        exchange.getResponseHeaders().add("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"");
                        exchange.sendResponseHeaders(401, -1);
                    } else {
                        secondNonce.set(exchange.getRequestHeaders().getFirst("DPoP-Nonce"));
                        byte[] ok = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
                        exchange.sendResponseHeaders(200, ok.length);
                        exchange.getResponseBody().write(ok);
                    }
                    exchange.close();
                    Assertions.assertThat(proof).isNotNull();
                });
        server.start();
        try {
            String htu = "http://127.0.0.1:" + server.getAddress().getPort() + "/hop";
            RelayDpopHttp.Response response =
                    RelayDpopHttp.execute(
                            "POST",
                            htu,
                            "tok",
                            "{}".getBytes(StandardCharsets.UTF_8),
                            (htm, url, token, nonce) -> "proof-" + (nonce == null ? "none" : nonce),
                            3_000);
            Assertions.assertThat(response.status()).isEqualTo(200);
            Assertions.assertThat(hits.get()).isEqualTo(2);
            Assertions.assertThat(secondNonce.get()).isEqualTo("server-nonce");
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void logicalLineCapWideReflowCookedOscAndSingleRowPin() throws Exception {
        AnsiTerminalBuffer capped = new AnsiTerminalBuffer(40, 8, 2_000);
        StringBuilder flood = new StringBuilder();
        for (int i = 0; i < 20_000; i++) {
            flood.append('A');
        }
        capped.appendAnsi(flood.toString());
        String joined = capped.snapshotPlainText().replace("\n", "");
        Assertions.assertThat(joined.length()).as("%s", "wrapped logical line must stop at the 16 KiB cap").isEqualTo(AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS);
        capped.appendAnsi("\nAFTER-CAP");
        Assertions.assertThat(capped.snapshotPlainText().contains("AFTER-CAP")).as("%s", "a hard newline must reopen the logical-line budget").isTrue();
        AnsiTerminalBuffer spilled = new AnsiTerminalBuffer(40, 8, 256);
        spilled.appendAnsi(flood.toString());
        Assertions.assertThat(spilled.printableCodePointsWritten()).as("%s", "history eviction must not reopen the 16 KiB logical-line cap").isEqualTo(AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS);
        spilled.appendAnsi("MORE");
        Assertions.assertThat(spilled.printableCodePointsWritten()).as("%s", "writes after eviction must stay capped").isEqualTo(AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS);
        AnsiTerminalBuffer tiny = new AnsiTerminalBuffer(40, 1, 1);
        tiny.appendAnsi(flood.toString());
        Assertions.assertThat(tiny.printableCodePointsWritten()).as("%s", "rows=1 maxLines=1 must still enforce the 16 KiB cap").isEqualTo(AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS);
        AnsiTerminalBuffer wideChar = new AnsiTerminalBuffer(40, 8, 2_000);
        StringBuilder nearCap = new StringBuilder();
        for (int i = 0; i < AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS - 1; i++) {
            nearCap.append('A');
        }
        nearCap.append('\uD83D').append('\uDE00');
        wideChar.appendAnsi(nearCap.toString());
        Assertions.assertThat(wideChar.snapshotPlainText().replace("\n", "").length()
                        <= AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS).as("%s", "a width-2 code point must not push the logical line past 16 KiB").isTrue();
        AnsiTerminalBuffer rewritten = new AnsiTerminalBuffer(40, 8, 64);
        StringBuilder redraw = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            redraw.append("PROGRESS-").append(i).append('\r');
        }
        redraw.append("PROGRESS-DONE");
        rewritten.appendAnsi(redraw.toString());
        Assertions.assertThat(rewritten.snapshotPlainText().contains("PROGRESS-DONE")).as("%s", "CR rewrites must not consume the 16 KiB logical-line budget").isTrue();

        AnsiTerminalBuffer wide = new AnsiTerminalBuffer(240, 8, 64);
        Assertions.assertThat(wide.cols()).isEqualTo(AnsiTerminalBuffer.MAX_TERMINAL_COLS);
        StringBuilder wideLine = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            wideLine.append('W');
        }
        wide.appendAnsi(wideLine.toString());
        String[] before = wide.snapshotPlainText().split("\n", -1);
        Assertions.assertThat(before.length).isEqualTo(1);
        Assertions.assertThat(before[0].length()).isEqualTo(200);
        wide.resize(40, 8);
        Assertions.assertThat(wide.cols()).isEqualTo(40);
        String[] after = wide.snapshotPlainText().split("\n", -1);
        int nonempty = 0;
        StringBuilder recon = new StringBuilder();
        for (int i = 0; i < after.length; i++) {
            if (!after[i].isEmpty()) {
                nonempty++;
                recon.append(after[i]);
            }
        }
        Assertions.assertThat(nonempty).as("%s", "200 cols must reflow onto five 40-col rows").isEqualTo(5);
        Assertions.assertThat(recon.toString()).isEqualTo(wideLine.toString());
        Assertions.assertThat(AnsiTerminalBuffer.clampCols(65_535)).isEqualTo(AnsiTerminalBuffer.MAX_TERMINAL_COLS);

        AnsiTerminalBuffer cooked = new AnsiTerminalBuffer(40, 8, 32);
        Assertions.assertThat(cooked.cookedMode()).isTrue();
        cooked.appendAnsi("\u001b]10;?\u0007\u001b]11;?\u0007");
        Assertions.assertThat(cooked.drainHostReplies().isEmpty()).isTrue();
        AnsiTerminalBuffer raw = new AnsiTerminalBuffer(40, 8, 32);
        raw.setCookedMode(false);
        raw.appendAnsi("\u001b]10;?\u0007\u001b]11;?\u0007");
        List<String> rawReplies = raw.drainHostReplies();
        Assertions.assertThat(rawReplies.size()).as("%s", rawReplies.toString()).isEqualTo(2);
        Assertions.assertThat(rawReplies.get(0).startsWith("\u001b]10;rgb:")).as("%s", rawReplies.get(0)).isTrue();
        Assertions.assertThat(rawReplies.get(1).startsWith("\u001b]11;rgb:")).as("%s", rawReplies.get(1)).isTrue();

        AnsiTerminalBuffer oneRow = new AnsiTerminalBuffer(40, 1, 1);
        Assertions.assertThat(oneRow.rows()).isEqualTo(1);
        StringBuilder hist = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            hist.append("ROWPIN-").append(i).append('\n');
        }
        oneRow.appendAnsi(hist.toString());
        Assertions.assertThat(oneRow.snapshotPlainText().contains("ROWPIN-7")).as("%s", oneRow.snapshotPlainText()).isTrue();
        Assertions.assertThat(historySize(oneRow) > 1).as("%s", "rows=1 cursor-page pin must keep history above maxLines").isTrue();
    }

    @Test
    public void pageChunkDropsOversizedPagesInsteadOfRecycling() {
        synchronized (PageChunk.class) {
            PageChunk chunk = PageChunk.acquire();
            String huge = "x".repeat(300_000);
            chunk.add(
                    new AnsiTerminalBuffer.StyledLine(
                            1L,
                            java.util.Collections.singletonList(
                                    new AnsiTerminalBuffer.StyledSpan(
                                            huge, 0xFFFFFFFF, 0xFF000000, false, false, false, false, false)),
                            false,
                            ""));
            Assertions.assertThat(chunk.oversized() || chunk.estimatedBytes() > PageChunk.OVERSIZED_PAGE_BYTES).isTrue();
            int before = PageChunk.pooledCount();
            PageChunk.release(chunk);
            Assertions.assertThat(PageChunk.pooledCount()).isEqualTo(before);
        }
    }

    private static String plain(List<AnsiTerminalBuffer.StyledLine> lines) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) {
                sb.append('\n');
            }
            sb.append(lines.get(i).plainText());
        }
        return sb.toString();
    }
}
