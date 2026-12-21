package io.shafthq.chaosterm.core;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.testng.Assert;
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
        Assert.assertTrue(before.size() > PageChunk.LINES_PER_PAGE, "need a full page");
        buf.compressInactiveScrollback();
        Assert.assertTrue(buf.scrollbackCompressed());
        List<AnsiTerminalBuffer.StyledLine> during = buf.snapshotLines(false);
        Assert.assertEquals(plain(during), plain(before));
        Assert.assertFalse(buf.scrollbackCompressed());
        buf.compressInactiveScrollback();
        buf.expandScrollback();
        Assert.assertFalse(buf.scrollbackCompressed());
        Assert.assertEquals(plain(buf.snapshotLines(false)), plain(before));

        AnsiTerminalBuffer capped = new AnsiTerminalBuffer(20, 6, 2_000);
        capped.setMaxScrollbackBytes(64 * 1024);
        StringBuilder flood = new StringBuilder();
        for (int i = 0; i < 800; i++) {
            flood.append("CAP-").append(i).append("-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n");
        }
        capped.appendAnsi(flood.toString());
        Assert.assertTrue(capped.snapshotLines(false).size() <= 2_000 + 6);
        int cappedBytes = 0;
        List<AnsiTerminalBuffer.StyledLine> cappedSnap = capped.snapshotLines(false);
        for (int i = 0; i < cappedSnap.size(); i++) {
            cappedBytes += PageChunk.estimateLineBytes(cappedSnap.get(i));
        }
        Assert.assertTrue(cappedBytes <= 64 * 1024 + (6 * 256), "byte cap must evict history");
    }

    @Test
    public void historyKeepsMaxLinesAfterOverflow() throws Exception {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(20, 4, 5);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 20; i++) {
            sb.append("HIST-").append(i).append('\n');
        }
        buf.appendAnsi(sb.toString());
        Assert.assertEquals(historySize(buf), 5, "history must keep maxLines after overflow");
    }

    @Test
    public void historyOversizedPagesAreNotReturnedToThePool() {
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
            Assert.assertEquals(
                    PageChunk.pooledCount(),
                    0,
                    "oversized history pages must not return to the pool");
        } finally {
            for (int i = 0; i < held.size(); i++) {
                PageChunk.release(held.get(i));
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
        Assert.assertEquals(StreamingLeaseHud.format(12_000L, ""), "Lease 12s");
        Assert.assertEquals(
                StreamingLeaseHud.format(0L, StreamingLeaseHud.LAYER_LEASE_POLICY),
                "Lease denied · LEASE_POLICY");
        Assert.assertEquals(
                StreamingLeaseHud.format(5_000L, StreamingLeaseHud.LAYER_PERIMETER_TRANSPORT),
                "Lease denied · PERIMETER_TRANSPORT");
        Assert.assertEquals(
                StreamingLeaseHud.format(5_000L, StreamingLeaseHud.LAYER_CONTENT_SCANNER),
                "Lease denied · CONTENT_SCANNER");
        Assert.assertFalse(StreamingLeaseHud.emitsSigwinch());
        WsEnvelope lease = WsEnvelope.streamingLease(9_000L, "");
        Assert.assertEquals(lease.type(), WsEnvelope.TYPE_STREAMING_LEASE);
        Assert.assertEquals(lease.data(), "9000");
        WsEnvelope resolved = WsEnvelope.interruptResolved("int-1", "approve");
        Assert.assertEquals(resolved.type(), WsEnvelope.TYPE_INTERRUPT_RESOLVED);
        Assert.assertEquals(resolved.data(), "int-1");
        Assert.assertEquals(resolved.message(), "approve");
    }

    @Test
    public void dpopNonceClaimAndRelayHopRetriesOnce() throws Exception {
        DpopProofBuilder builder = new DpopProofBuilder();
        String withNonce =
                builder.signingInput("POST", "https://relay.example/hop", 1_700_000_000L, "jti-1", "ath", "n-1");
        String payload = new String(
                java.util.Base64.getUrlDecoder().decode(withNonce.substring(withNonce.indexOf('.') + 1)),
                StandardCharsets.UTF_8);
        Assert.assertTrue(payload.contains("\"nonce\":\"n-1\""), payload);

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
                    Assert.assertNotNull(proof);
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
            Assert.assertEquals(response.status(), 200);
            Assert.assertEquals(hits.get(), 2);
            Assert.assertEquals(secondNonce.get(), "server-nonce");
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
        Assert.assertEquals(
                joined.length(),
                AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS,
                "wrapped logical line must stop at the 16 KiB cap");
        capped.appendAnsi("\nAFTER-CAP");
        Assert.assertTrue(
                capped.snapshotPlainText().contains("AFTER-CAP"),
                "a hard newline must reopen the logical-line budget");
        AnsiTerminalBuffer spilled = new AnsiTerminalBuffer(40, 8, 256);
        spilled.appendAnsi(flood.toString());
        Assert.assertEquals(
                spilled.printableCodePointsWritten(),
                AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS,
                "history eviction must not reopen the 16 KiB logical-line cap");
        spilled.appendAnsi("MORE");
        Assert.assertEquals(
                spilled.printableCodePointsWritten(),
                AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS,
                "writes after eviction must stay capped");
        AnsiTerminalBuffer tiny = new AnsiTerminalBuffer(40, 1, 1);
        tiny.appendAnsi(flood.toString());
        Assert.assertEquals(
                tiny.printableCodePointsWritten(),
                AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS,
                "rows=1 maxLines=1 must still enforce the 16 KiB cap");
        AnsiTerminalBuffer wideChar = new AnsiTerminalBuffer(40, 8, 2_000);
        StringBuilder nearCap = new StringBuilder();
        for (int i = 0; i < AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS - 1; i++) {
            nearCap.append('A');
        }
        nearCap.append('\uD83D').append('\uDE00');
        wideChar.appendAnsi(nearCap.toString());
        Assert.assertTrue(
                wideChar.snapshotPlainText().replace("\n", "").length()
                        <= AnsiTerminalBuffer.MAX_LOGICAL_LINE_CHARS,
                "a width-2 code point must not push the logical line past 16 KiB");
        AnsiTerminalBuffer rewritten = new AnsiTerminalBuffer(40, 8, 64);
        StringBuilder redraw = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            redraw.append("PROGRESS-").append(i).append('\r');
        }
        redraw.append("PROGRESS-DONE");
        rewritten.appendAnsi(redraw.toString());
        Assert.assertTrue(
                rewritten.snapshotPlainText().contains("PROGRESS-DONE"),
                "CR rewrites must not consume the 16 KiB logical-line budget");

        AnsiTerminalBuffer wide = new AnsiTerminalBuffer(240, 8, 64);
        Assert.assertEquals(wide.cols(), AnsiTerminalBuffer.MAX_TERMINAL_COLS);
        StringBuilder wideLine = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            wideLine.append('W');
        }
        wide.appendAnsi(wideLine.toString());
        String[] before = wide.snapshotPlainText().split("\n", -1);
        Assert.assertEquals(before.length, 1);
        Assert.assertEquals(before[0].length(), 200);
        wide.resize(40, 8);
        Assert.assertEquals(wide.cols(), 40);
        String[] after = wide.snapshotPlainText().split("\n", -1);
        int nonempty = 0;
        StringBuilder recon = new StringBuilder();
        for (int i = 0; i < after.length; i++) {
            if (!after[i].isEmpty()) {
                nonempty++;
                recon.append(after[i]);
            }
        }
        Assert.assertEquals(nonempty, 5, "200 cols must reflow onto five 40-col rows");
        Assert.assertEquals(recon.toString(), wideLine.toString());
        Assert.assertEquals(AnsiTerminalBuffer.clampCols(65_535), AnsiTerminalBuffer.MAX_TERMINAL_COLS);

        AnsiTerminalBuffer cooked = new AnsiTerminalBuffer(40, 8, 32);
        Assert.assertTrue(cooked.cookedMode());
        cooked.appendAnsi("\u001b]10;?\u0007\u001b]11;?\u0007");
        Assert.assertTrue(cooked.drainHostReplies().isEmpty());
        AnsiTerminalBuffer raw = new AnsiTerminalBuffer(40, 8, 32);
        raw.setCookedMode(false);
        raw.appendAnsi("\u001b]10;?\u0007\u001b]11;?\u0007");
        List<String> rawReplies = raw.drainHostReplies();
        Assert.assertEquals(rawReplies.size(), 2, rawReplies.toString());
        Assert.assertTrue(rawReplies.get(0).startsWith("\u001b]10;rgb:"), rawReplies.get(0));
        Assert.assertTrue(rawReplies.get(1).startsWith("\u001b]11;rgb:"), rawReplies.get(1));

        AnsiTerminalBuffer oneRow = new AnsiTerminalBuffer(40, 1, 1);
        Assert.assertEquals(oneRow.rows(), 1);
        StringBuilder hist = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            hist.append("ROWPIN-").append(i).append('\n');
        }
        oneRow.appendAnsi(hist.toString());
        Assert.assertTrue(oneRow.snapshotPlainText().contains("ROWPIN-7"), oneRow.snapshotPlainText());
        Assert.assertTrue(
                historySize(oneRow) > 1,
                "rows=1 cursor-page pin must keep history above maxLines");
    }

    @Test
    public void pageChunkDropsOversizedPagesInsteadOfRecycling() {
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
        Assert.assertTrue(chunk.oversized() || chunk.estimatedBytes() > PageChunk.OVERSIZED_PAGE_BYTES);
        int before = PageChunk.pooledCount();
        PageChunk.release(chunk);
        Assert.assertEquals(PageChunk.pooledCount(), before);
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
