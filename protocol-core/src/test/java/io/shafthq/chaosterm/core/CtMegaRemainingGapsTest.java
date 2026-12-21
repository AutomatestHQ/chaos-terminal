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
