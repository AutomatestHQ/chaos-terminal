package io.shafthq.chaosterm.android;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite covering RFC 6455 frame/upgrade codecs, WSS URI parsing, and UTF-8
 * codepoint-safe chunking in {@link MtlsWsClientCodec}.
 */
public final class MtlsWsClientCodecTest {

    private static final class FixedMaskRandom extends SecureRandom {
        private final byte[] mask;

        FixedMaskRandom(byte b0, byte b1, byte b2, byte b3) {
            this.mask = new byte[] {b0, b1, b2, b3};
        }

        @Override
        public void nextBytes(byte[] bytes) {
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = mask[i % mask.length];
            }
        }
    }

    private static final class RecordingControlListener
            implements MtlsWsClientCodec.FrameControlListener {
        int inboundActivityCount;
        int pongCount;
        final List<byte[]> pings = new ArrayList<>();

        @Override
        public void onInboundActivity() {
            inboundActivityCount++;
        }

        @Override
        public void onPing(byte[] payload) {
            pings.add(payload);
        }

        @Override
        public void onPong() {
            pongCount++;
        }
    }

    @Test
    public void testIsEphemeralQuickTunnelHost() {
        Assert.assertFalse(MtlsWsClientCodec.isEphemeralQuickTunnelHost(null));
        Assert.assertFalse(MtlsWsClientCodec.isEphemeralQuickTunnelHost(""));
        Assert.assertFalse(MtlsWsClientCodec.isEphemeralQuickTunnelHost("trycloudflare.com"));
        Assert.assertFalse(MtlsWsClientCodec.isEphemeralQuickTunnelHost("chaos.example.invalid"));
        Assert.assertTrue(
                MtlsWsClientCodec.isEphemeralQuickTunnelHost("alpha-beta.trycloudflare.com"));
        Assert.assertTrue(
                MtlsWsClientCodec.isEphemeralQuickTunnelHost("  ALPHA-BETA.TRYCLOUDFLARE.COM  "));
    }

    @Test
    public void testParseWssTarget() {
        MtlsWsClientCodec.ParsedWssTarget def =
                MtlsWsClientCodec.parseWssTarget("wss://term.example.invalid");
        Assert.assertNotNull(def);
        Assert.assertEquals(def.host, "term.example.invalid");
        Assert.assertEquals(def.port, 443);
        Assert.assertEquals(def.path, MtlsWsClientCodec.WS_PATH);

        MtlsWsClientCodec.ParsedWssTarget custom =
                MtlsWsClientCodec.parseWssTarget("https://term.example.invalid:8443/custom/ws");
        Assert.assertNotNull(custom);
        Assert.assertEquals(custom.host, "term.example.invalid");
        Assert.assertEquals(custom.port, 8443);
        Assert.assertEquals(custom.path, "/custom/ws");

        MtlsWsClientCodec.ParsedWssTarget schemeRelative =
                MtlsWsClientCodec.parseWssTarget("//alpha-beta.trycloudflare.com/chaosterm/ws");
        Assert.assertNotNull(schemeRelative);
        Assert.assertEquals(schemeRelative.host, "alpha-beta.trycloudflare.com");
        Assert.assertEquals(schemeRelative.port, 443);
        Assert.assertEquals(schemeRelative.path, "/chaosterm/ws");

        Assert.assertNull(MtlsWsClientCodec.parseWssTarget(null));
        Assert.assertNull(MtlsWsClientCodec.parseWssTarget("   "));
        Assert.assertNull(MtlsWsClientCodec.parseWssTarget("ws://term.example.invalid/ws"));
        Assert.assertNull(MtlsWsClientCodec.parseWssTarget("http://term.example.invalid/ws"));
        Assert.assertNull(MtlsWsClientCodec.parseWssTarget("wss://api.trycloudflare.com/ws"));
        Assert.assertNull(MtlsWsClientCodec.parseWssTarget("wss://bad host/ws"));
    }

    @Test
    public void testSplitUtf8CodepointSafeChunks() {
        Assert.assertTrue(MtlsWsClientCodec.splitUtf8CodepointSafeChunks(null, 8).isEmpty());
        Assert.assertTrue(
                MtlsWsClientCodec.splitUtf8CodepointSafeChunks(new byte[0], 8).isEmpty());

        byte[] small = "abc".getBytes(StandardCharsets.UTF_8);
        List<byte[]> single = MtlsWsClientCodec.splitUtf8CodepointSafeChunks(small, 16);
        Assert.assertEquals(single.size(), 1);
        Assert.assertEquals(single.get(0), small);

        // Mix 1-byte ASCII, 2-byte Arabic/Latin, 3-byte CJK, and 4-byte emoji.
        String mixed = "aéم中😀b🚀ع漢";
        byte[] utf8 = mixed.getBytes(StandardCharsets.UTF_8);
        for (int cap : new int[] {1, 4, 5, 6, 7}) {
            List<byte[]> chunks = MtlsWsClientCodec.splitUtf8CodepointSafeChunks(utf8, cap);
            int effectiveCap = Math.max(4, cap);
            ByteArrayOutputStream reassembled = new ByteArrayOutputStream();
            for (byte[] chunk : chunks) {
                Assert.assertTrue(chunk.length > 0 && chunk.length <= effectiveCap);
                String decoded = new String(chunk, StandardCharsets.UTF_8);
                Assert.assertFalse(decoded.contains("\uFFFD"), "Split UTF-8 codepoint for cap=" + cap);
                reassembled.write(chunk, 0, chunk.length);
            }
            Assert.assertEquals(reassembled.toByteArray(), utf8);
        }
    }

    @Test
    public void testBuildUpgradeRequest() {
        String defaultPathReq =
                MtlsWsClientCodec.buildUpgradeRequest("host.invalid", 443, null, "dGhlIHNhbXBsZQ==");
        Assert.assertTrue(defaultPathReq.startsWith("GET /chaosterm/ws HTTP/1.1\r\n"));
        Assert.assertTrue(defaultPathReq.contains("Host: host.invalid:443\r\n"));
        Assert.assertTrue(defaultPathReq.contains("Upgrade: websocket\r\n"));
        Assert.assertTrue(defaultPathReq.contains("Connection: Upgrade\r\n"));
        Assert.assertTrue(defaultPathReq.contains("Sec-WebSocket-Key: dGhlIHNhbXBsZQ==\r\n"));
        Assert.assertTrue(defaultPathReq.contains("Sec-WebSocket-Version: 13\r\n"));
        Assert.assertTrue(
                defaultPathReq.endsWith("Origin: https://chaos-terminal.automatest.org\r\n\r\n"));

        String emptyPathReq =
                MtlsWsClientCodec.buildUpgradeRequest("host.invalid", 8443, "", "key==");
        Assert.assertTrue(emptyPathReq.startsWith("GET /chaosterm/ws HTTP/1.1\r\n"));

        String customReq =
                MtlsWsClientCodec.buildUpgradeRequest("host.invalid", 8443, "/alt/ws", "key==");
        Assert.assertTrue(customReq.startsWith("GET /alt/ws HTTP/1.1\r\n"));
    }

    @Test
    public void testReadUpgradeAcceptHeader() throws IOException {
        String ok =
                "HTTP/1.1 101 Switching Protocols\r\n"
                        + "Upgrade: websocket\r\n"
                        + "sec-websocket-accept:  s3pPLMBiTxaQ9kYGzzhZRbK+xOo=  \r\n"
                        + "\r\n";
        Assert.assertEquals(
                MtlsWsClientCodec.readUpgradeAcceptHeader(asciiStream(ok)),
                "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

        String missing =
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        Assert.assertNull(MtlsWsClientCodec.readUpgradeAcceptHeader(asciiStream(missing)));

        Assert.assertThrows(
                IOException.class,
                () ->
                        MtlsWsClientCodec.readUpgradeAcceptHeader(
                                asciiStream("HTTP/1.1 403 Forbidden\r\n\r\n")));
        try {
            MtlsWsClientCodec.readUpgradeAcceptHeader(
                    asciiStream("HTTP/1.1 202 Accepted\r\n\r\n"));
            Assert.fail("HTTP 202 keep-alive must not complete a WebSocket upgrade");
        } catch (IOException expected) {
            Assert.assertTrue(
                    expected.getMessage() != null && expected.getMessage().contains("202"),
                    expected.getMessage());
        }
        Assert.assertThrows(
                IOException.class,
                () -> MtlsWsClientCodec.readUpgradeAcceptHeader(new ByteArrayInputStream(new byte[0])));

        StringBuilder oversized = new StringBuilder("HTTP/1.1 101 Switching Protocols\r\n");
        String chunk = "a".repeat(6_000);
        for (int i = 0; i < 6; i++) {
            oversized.append("X-Pad-").append(i).append(": ").append(chunk).append("\r\n");
        }
        oversized.append("\r\n");
        Assert.assertThrows(
                IOException.class,
                () -> MtlsWsClientCodec.readUpgradeAcceptHeader(asciiStream(oversized.toString())));
    }

    @Test
    public void testReadHttpHeaderLineAndStreamHelpers() throws IOException {
        Assert.assertNull(MtlsWsClientCodec.readHttpHeaderLine(new ByteArrayInputStream(new byte[0])));
        Assert.assertEquals(
                MtlsWsClientCodec.readHttpHeaderLine(asciiStream("Header: value\r\nNext")),
                "Header: value");
        Assert.assertEquals(
                MtlsWsClientCodec.readHttpHeaderLine(asciiStream("partial-eof")), "partial-eof");

        String tooLong = "X-Long: " + "a".repeat(MtlsWsClientCodec.MAX_HTTP_HEADER_LINE_BYTES + 1);
        Assert.assertThrows(
                IOException.class,
                () -> MtlsWsClientCodec.readHttpHeaderLine(asciiStream(tooLong)));

        Assert.assertEquals(
                MtlsWsClientCodec.readByteStrict(new ByteArrayInputStream(new byte[] {(byte) 0xFE})),
                0xFE);
        Assert.assertThrows(
                EOFException.class,
                () -> MtlsWsClientCodec.readByteStrict(new ByteArrayInputStream(new byte[0])));

        byte[] target = new byte[5];
        InputStream trickle =
                new InputStream() {
                    private final byte[] src = {10, 20, 30, 40, 50};
                    private int idx;

                    @Override
                    public int read() {
                        return idx < src.length ? (src[idx++] & 0xFF) : -1;
                    }

                    @Override
                    public int read(byte[] b, int off, int len) {
                        if (idx >= src.length) {
                            return -1;
                        }
                        int take = Math.min(2, Math.min(len, src.length - idx));
                        System.arraycopy(src, idx, b, off, take);
                        idx += take;
                        return take;
                    }
                };
        MtlsWsClientCodec.readFully(trickle, target);
        Assert.assertEquals(target, new byte[] {10, 20, 30, 40, 50});
        Assert.assertThrows(
                EOFException.class,
                () ->
                        MtlsWsClientCodec.readFully(
                                new ByteArrayInputStream(new byte[] {1, 2}), new byte[4]));
    }

    @Test
    public void testWriteMaskedFrameAndRoundTripBoundaries() throws IOException {
        FixedMaskRandom rng = new FixedMaskRandom((byte) 0x37, (byte) 0xFA, (byte) 0x21, (byte) 0x3D);
        byte[] maskKeyScratch = new byte[4];
        byte[] maskScratch = new byte[17];

        // Null payload -> empty masked frame.
        ByteArrayOutputStream nullOut = new ByteArrayOutputStream();
        MtlsWsClientCodec.writeMaskedFrame(
                nullOut, MtlsWsClientCodec.OPCODE_TEXT, null, rng, maskKeyScratch, maskScratch);
        byte[] nullFrame = nullOut.toByteArray();
        Assert.assertEquals(nullFrame[0] & 0xFF, 0x81);
        Assert.assertEquals(nullFrame[1] & 0xFF, 0x80);
        RecordingControlListener listener = new RecordingControlListener();
        MtlsWsClientCodec.WsFrame decodedNull =
                MtlsWsClientCodec.readNextCompleteMessage(
                        new ByteArrayInputStream(nullFrame), listener);
        Assert.assertNotNull(decodedNull);
        Assert.assertEquals(decodedNull.opcode, MtlsWsClientCodec.OPCODE_TEXT);
        Assert.assertEquals(decodedNull.payload.length, 0);

        // Exercise 7-bit (125), 16-bit (126, 65535), and 64-bit (65536) length headers + scratch wrapping.
        for (int len : new int[] {0, 125, 126, 65_535, 65_536}) {
            byte[] payload = new byte[len];
            for (int i = 0; i < len; i++) {
                payload[i] = (byte) ((i * 31 + 7) & 0xFF);
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            MtlsWsClientCodec.writeMaskedFrame(
                    out, MtlsWsClientCodec.OPCODE_BINARY, payload, rng, maskKeyScratch, maskScratch);
            byte[] wire = out.toByteArray();
            Assert.assertEquals(wire[0] & 0xFF, 0x82);
            int expectedLenCode = len <= 125 ? len : (len <= 65_535 ? 126 : 127);
            Assert.assertEquals(wire[1] & 0xFF, 0x80 | expectedLenCode);

            MtlsWsClientCodec.WsFrame frame =
                    MtlsWsClientCodec.readNextCompleteMessage(
                            new ByteArrayInputStream(wire), new RecordingControlListener());
            Assert.assertNotNull(frame);
            Assert.assertEquals(frame.opcode, MtlsWsClientCodec.OPCODE_BINARY);
            Assert.assertEquals(frame.payload, payload);
        }
    }

    @Test
    public void testReadNextCompleteMessageControlAndFragmentation() throws IOException {
        RecordingControlListener listener = new RecordingControlListener();
        Assert.assertNull(
                MtlsWsClientCodec.readNextCompleteMessage(
                        new ByteArrayInputStream(new byte[0]), listener));

        ByteArrayOutputStream closeStream = new ByteArrayOutputStream();
        writeServerFrame(closeStream, true, MtlsWsClientCodec.OPCODE_CLOSE, new byte[0]);
        Assert.assertNull(
                MtlsWsClientCodec.readNextCompleteMessage(
                        new ByteArrayInputStream(closeStream.toByteArray()), listener));

        // Fragmented text message interleaved with PING and PONG control frames.
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        writeServerFrame(
                stream,
                false,
                MtlsWsClientCodec.OPCODE_TEXT,
                "Hello ".getBytes(StandardCharsets.UTF_8));
        writeServerFrame(
                stream,
                true,
                MtlsWsClientCodec.OPCODE_PING,
                "hb".getBytes(StandardCharsets.UTF_8));
        writeServerFrame(stream, true, MtlsWsClientCodec.OPCODE_PONG, new byte[0]);
        writeServerFrame(
                stream,
                true,
                MtlsWsClientCodec.OPCODE_CONTINUATION,
                "World".getBytes(StandardCharsets.UTF_8));

        RecordingControlListener fragListener = new RecordingControlListener();
        MtlsWsClientCodec.WsFrame msg =
                MtlsWsClientCodec.readNextCompleteMessage(
                        new ByteArrayInputStream(stream.toByteArray()), fragListener);
        Assert.assertNotNull(msg);
        Assert.assertEquals(msg.opcode, MtlsWsClientCodec.OPCODE_TEXT);
        Assert.assertEquals(new String(msg.payload, StandardCharsets.UTF_8), "Hello World");
        Assert.assertEquals(fragListener.pings.size(), 1);
        Assert.assertEquals(new String(fragListener.pings.get(0), StandardCharsets.UTF_8), "hb");
        Assert.assertEquals(fragListener.pongCount, 1);
        Assert.assertEquals(fragListener.inboundActivityCount, 8);

        // Unexpected continuation frame.
        ByteArrayOutputStream orphanCont = new ByteArrayOutputStream();
        writeServerFrame(orphanCont, true, MtlsWsClientCodec.OPCODE_CONTINUATION, new byte[] {1});
        Assert.assertThrows(
                IOException.class,
                () ->
                        MtlsWsClientCodec.readNextCompleteMessage(
                                new ByteArrayInputStream(orphanCont.toByteArray()),
                                new RecordingControlListener()));

        // New data frame while a fragmented message is open.
        ByteArrayOutputStream interleavedData = new ByteArrayOutputStream();
        writeServerFrame(interleavedData, false, MtlsWsClientCodec.OPCODE_TEXT, new byte[] {'a'});
        writeServerFrame(interleavedData, true, MtlsWsClientCodec.OPCODE_TEXT, new byte[] {'b'});
        Assert.assertThrows(
                IOException.class,
                () ->
                        MtlsWsClientCodec.readNextCompleteMessage(
                                new ByteArrayInputStream(interleavedData.toByteArray()),
                                new RecordingControlListener()));

        // Single frame exceeding 4 MiB cap and negative 64-bit length.
        byte[] overCap = new byte[] {(byte) 0x82, 127, 0, 0, 0, 0, 0, 0x40, 0, 0x01};
        Assert.assertThrows(
                IOException.class,
                () ->
                        MtlsWsClientCodec.readNextCompleteMessage(
                                new ByteArrayInputStream(overCap), new RecordingControlListener()));

        byte[] negativeLen =
                new byte[] {(byte) 0x82, 127, (byte) 0x80, 0, 0, 0, 0, 0, 0, 0x01};
        Assert.assertThrows(
                IOException.class,
                () ->
                        MtlsWsClientCodec.readNextCompleteMessage(
                                new ByteArrayInputStream(negativeLen),
                                new RecordingControlListener()));

        // Fragmented message exceeding 4 MiB cap across two valid-sized frames.
        ByteArrayOutputStream fragOverCap = new ByteArrayOutputStream();
        writeServerFrame(fragOverCap, false, MtlsWsClientCodec.OPCODE_BINARY, new byte[] {1});
        byte[] maxFramePayload = new byte[MtlsWsClientCodec.MAX_FRAME_PAYLOAD_BYTES];
        Arrays.fill(maxFramePayload, (byte) 2);
        writeServerFrame(
                fragOverCap, true, MtlsWsClientCodec.OPCODE_CONTINUATION, maxFramePayload);
        Assert.assertThrows(
                IOException.class,
                () ->
                        MtlsWsClientCodec.readNextCompleteMessage(
                                new ByteArrayInputStream(fragOverCap.toByteArray()),
                                new RecordingControlListener()));
    }

    private static ByteArrayInputStream asciiStream(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.US_ASCII));
    }

    private static void writeServerFrame(
            ByteArrayOutputStream out, boolean fin, int opcode, byte[] payload) {
        out.write((fin ? 0x80 : 0x00) | (opcode & 0x0F));
        int len = payload.length;
        if (len <= 125) {
            out.write(len);
        } else if (len <= 65_535) {
            out.write(126);
            out.write((len >>> 8) & 0xFF);
            out.write(len & 0xFF);
        } else {
            out.write(127);
            long l = len;
            for (int shift = 56; shift >= 0; shift -= 8) {
                out.write((int) ((l >>> shift) & 0xFFL));
            }
        }
        out.write(payload, 0, payload.length);
    }
}
