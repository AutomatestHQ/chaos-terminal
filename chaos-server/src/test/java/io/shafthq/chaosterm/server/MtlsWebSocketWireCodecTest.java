package io.shafthq.chaosterm.server;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Unit tests for RFC 6455 HTTP upgrade, accept hash, frame encode/decode, fragmentation,
 * control-frame constraints, and deadline helpers in {@link MtlsWebSocketWireCodec}.
 */
public final class MtlsWebSocketWireCodecTest {

    private static final String RFC6455_SAMPLE_KEY = "dGhlIHNhbXBsZSBub25jZQ==";
    private static final String RFC6455_SAMPLE_ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    private static final byte[] SAMPLE_MASK = new byte[]{0x37, (byte) 0xFA, 0x21, 0x3D};

    @Test
    public void rfc6455AcceptHashMatchesOfficialVectorAndUpgradeResponse() throws Exception {
        Assert.assertEquals(
                MtlsWebSocketServer.RFC6455_ACCEPT_GUID, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        Assert.assertEquals(
                MtlsWebSocketServer.computeSecWebSocketAccept(RFC6455_SAMPLE_KEY),
                RFC6455_SAMPLE_ACCEPT);

        String req = "GET /ws HTTP/1.1\r\n"
                + "Host: example.com\r\n"
                + "upgrade: WebSocket\r\n"
                + "Connection: keep-alive\r\n"
                + "Connection: Upgrade\r\n"
                + "MalformedHeaderWithoutColon\r\n"
                + "Sec-WebSocket-Version: 13\r\n"
                + "Sec-WebSocket-Key: " + RFC6455_SAMPLE_KEY + "\r\n\r\n";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        MtlsWebSocketWireCodec.performHttpWebSocketUpgrade(
                asciiStream(req), out, 4096, 1024, MtlsWebSocketServer::computeSecWebSocketAccept);
        String resp = out.toString(StandardCharsets.US_ASCII);
        Assert.assertEquals(
                resp,
                "HTTP/1.1 101 Switching Protocols\r\n"
                        + "Upgrade: websocket\r\n"
                        + "Connection: Upgrade\r\n"
                        + "Sec-WebSocket-Accept: " + RFC6455_SAMPLE_ACCEPT + "\r\n\r\n");
    }

    @Test
    public void hexAndSecWebSocketKeyValidatorsCheckBoundaries() {
        Assert.assertFalse(MtlsWebSocketWireCodec.isValidHexAtLeast(null, 4));
        Assert.assertFalse(MtlsWebSocketWireCodec.isValidHexAtLeast("", 2));
        Assert.assertTrue(MtlsWebSocketWireCodec.isValidHexAtLeast("", 0));
        Assert.assertFalse(MtlsWebSocketWireCodec.isValidHexAtLeast("abc", 2));
        Assert.assertFalse(MtlsWebSocketWireCodec.isValidHexAtLeast("ab", 4));
        Assert.assertFalse(MtlsWebSocketWireCodec.isValidHexAtLeast("abcdgh", 4));
        Assert.assertFalse(MtlsWebSocketWireCodec.isValidHexAtLeast("ab cd", 4));
        Assert.assertTrue(MtlsWebSocketWireCodec.isValidHexAtLeast("  09aBfF  ", 6));
        Assert.assertTrue(MtlsWebSocketWireCodec.isValidHexAtLeast("00", 2));

        Assert.assertFalse(MtlsWebSocketWireCodec.isValidSecWebSocketKey(null));
        Assert.assertFalse(MtlsWebSocketWireCodec.isValidSecWebSocketKey("   "));
        Assert.assertFalse(MtlsWebSocketWireCodec.isValidSecWebSocketKey("not!base64"));
        Assert.assertFalse(
                MtlsWebSocketWireCodec.isValidSecWebSocketKey(Base64.getEncoder().encodeToString(new byte[15])));
        Assert.assertFalse(
                MtlsWebSocketWireCodec.isValidSecWebSocketKey(Base64.getEncoder().encodeToString(new byte[17])));
        Assert.assertTrue(MtlsWebSocketWireCodec.isValidSecWebSocketKey(RFC6455_SAMPLE_KEY));
        Assert.assertTrue(MtlsWebSocketWireCodec.isValidSecWebSocketKey("  " + RFC6455_SAMPLE_KEY + " "));
    }

    @Test
    public void readHttpHeadersBoundedHandlesExactLimitsRepeatedCrAndErrors() throws Exception {
        String headers = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        byte[] trailing = "AFTER".getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream combined = new ByteArrayOutputStream();
        combined.write(headers.getBytes(StandardCharsets.US_ASCII));
        combined.write(trailing);

        ByteArrayInputStream in = new ByteArrayInputStream(combined.toByteArray());
        byte[] read = MtlsWebSocketWireCodec.readHttpHeadersBounded(in, headers.length(), "GET / HTTP/1.1".length());
        Assert.assertEquals(new String(read, StandardCharsets.US_ASCII), headers);
        Assert.assertEquals(in.readAllBytes(), trailing);

        // State machine edge: repeated CR before CRLFCRLF
        String repeatedCr = "A: B\r\r\n\r\r\n\r\n";
        byte[] readCr = MtlsWebSocketWireCodec.readHttpHeadersBounded(asciiStream(repeatedCr), 64, 32);
        Assert.assertEquals(new String(readCr, StandardCharsets.US_ASCII), repeatedCr);

        // Total byte cap exceeded
        Assert.expectThrows(
                IOException.class,
                () -> MtlsWebSocketWireCodec.readHttpHeadersBounded(
                        asciiStream(headers), headers.length() - 1, 64));

        // Single line cap exceeded
        Assert.expectThrows(
                IOException.class,
                () -> MtlsWebSocketWireCodec.readHttpHeadersBounded(
                        asciiStream(headers), 128, "GET / HTTP/1.1".length() - 1));

        // EOF before terminator
        Assert.expectThrows(
                EOFException.class,
                () -> MtlsWebSocketWireCodec.readHttpHeadersBounded(
                        asciiStream("GET / HTTP/1.1\r\nHost: a\r\n"), 128, 64));
    }

    @Test
    public void performHttpWebSocketUpgradeRejectsInvalidRequestsWith400() {
        String[] badRequests = new String[]{
                "POST /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + RFC6455_SAMPLE_KEY + "\r\n\r\n",
                "GET /ws HTTP/1.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + RFC6455_SAMPLE_KEY + "\r\n\r\n",
                "GET /ws HTTP/1.1\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + RFC6455_SAMPLE_KEY + "\r\n\r\n",
                "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: close\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + RFC6455_SAMPLE_KEY + "\r\n\r\n",
                "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 12\r\nSec-WebSocket-Key: " + RFC6455_SAMPLE_KEY + "\r\n\r\n",
                "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: bad\r\n\r\n"
        };
        for (String bad : badRequests) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            Assert.expectThrows(
                    IOException.class,
                    () -> MtlsWebSocketWireCodec.performHttpWebSocketUpgrade(
                            asciiStream(bad), out, 4096, 1024, MtlsWebSocketServer::computeSecWebSocketAccept));
            Assert.assertTrue(
                    out.toString(StandardCharsets.US_ASCII).startsWith("HTTP/1.1 400 Bad Request\r\n"),
                    "Expected 400 response for: " + bad);
        }
    }

    @Test
    public void writeRawServerFrameEncodes7Bit16BitAnd64BitLengths() throws Exception {
        for (int len : new int[]{0, 1, 125, 126, 65_535, 65_536}) {
            byte[] payload = patternedBytes(len);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            MtlsWebSocketWireCodec.writeRawServerFrame(out, MtlsWebSocketWireCodec.WS_OP_BINARY, payload);
            byte[] wire = out.toByteArray();

            Assert.assertEquals(wire[0] & 0xFF, 0x82); // FIN=1, RSV=0, BINARY=2
            Assert.assertEquals(wire[1] & 0x80, 0); // server frame unmasked
            int headerLen;
            if (len <= 125) {
                Assert.assertEquals(wire[1] & 0x7F, len);
                headerLen = 2;
            } else if (len <= 0xFFFF) {
                Assert.assertEquals(wire[1] & 0x7F, 126);
                Assert.assertEquals(((wire[2] & 0xFF) << 8) | (wire[3] & 0xFF), len);
                headerLen = 4;
            } else {
                Assert.assertEquals(wire[1] & 0x7F, 127);
                long decodedLen = 0L;
                for (int i = 0; i < 8; i++) {
                    decodedLen = (decodedLen << 8) | (wire[2 + i] & 0xFFL);
                }
                Assert.assertEquals(decodedLen, len);
                headerLen = 10;
            }
            Assert.assertEquals(wire.length, headerLen + len);
            Assert.assertEquals(Arrays.copyOfRange(wire, headerLen, wire.length), payload);
        }
    }

    @Test
    public void readSingleRfc6455FrameDecodesMasked7Bit16BitAnd64BitPayloads() throws Exception {
        Assert.assertNull(MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(new byte[0]), 128));

        for (int len : new int[]{0, 1, 125, 126, 65_535, 65_536}) {
            byte[] payload = patternedBytes(len);
            byte[] encoded = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, payload);
            MtlsWebSocketWireCodec.RawWsFrame frame =
                    MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(encoded), 1_048_576);
            Assert.assertNotNull(frame);
            Assert.assertTrue(frame.fin());
            Assert.assertEquals(frame.opcode(), MtlsWebSocketWireCodec.WS_OP_TEXT);
            Assert.assertEquals(frame.payload(), payload);
        }

        // Non-FIN data frame preserved
        byte[] frag = encodeClientFrame(
                false, 0, MtlsWebSocketWireCodec.WS_OP_BINARY, true, SAMPLE_MASK, new byte[]{1, 2, 3});
        MtlsWebSocketWireCodec.RawWsFrame fragFrame =
                MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(frag), 128);
        Assert.assertNotNull(fragFrame);
        Assert.assertFalse(fragFrame.fin());
        Assert.assertEquals(fragFrame.opcode(), MtlsWebSocketWireCodec.WS_OP_BINARY);
        Assert.assertEquals(fragFrame.payload(), new byte[]{1, 2, 3});

        // Max valid control frame (125 bytes, FIN=1)
        byte[] maxPing = patternedBytes(125);
        byte[] pingWire = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_PING, true, SAMPLE_MASK, maxPing);
        MtlsWebSocketWireCodec.RawWsFrame pingFrame =
                MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(pingWire), 1024);
        Assert.assertNotNull(pingFrame);
        Assert.assertEquals(pingFrame.opcode(), MtlsWebSocketWireCodec.WS_OP_PING);
        Assert.assertEquals(pingFrame.payload(), maxPing);
    }

    @Test
    public void readSingleRfc6455FrameRejectsProtocolViolationsOversizedAndTruncatedFrames() {
        // Non-zero RSV bits
        for (int rsv : new int[]{0x10, 0x20, 0x40}) {
            byte[] wire = encodeClientFrame(true, rsv, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, new byte[]{1});
            Assert.assertEquals(
                    wireCloseCodeForInvalidFrame(wire, 1024),
                    MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);
        }
        // Unmasked client frame
        byte[] unmasked = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, false, SAMPLE_MASK, new byte[]{1});
        Assert.assertEquals(
                wireCloseCodeForInvalidFrame(unmasked, 1024),
                MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);

        // Fragmented and oversized control frames
        for (int op : new int[]{
                MtlsWebSocketWireCodec.WS_OP_CLOSE,
                MtlsWebSocketWireCodec.WS_OP_PING,
                MtlsWebSocketWireCodec.WS_OP_PONG}) {
            byte[] wire = encodeClientFrame(false, 0, op, true, SAMPLE_MASK, new byte[]{1});
            Assert.assertEquals(
                    wireCloseCodeForInvalidFrame(wire, 1024),
                    MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);

            byte[] oversizedCtrl = encodeClientFrame(true, 0, op, true, SAMPLE_MASK, new byte[126]);
            Assert.assertEquals(
                    wireCloseCodeForInvalidFrame(oversizedCtrl, 1024),
                    MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);
        }

        // Negative 64-bit payload length (high bit set)
        byte[] neg64 = new byte[]{(byte) 0x82, (byte) 0xFF, (byte) 0x80, 0, 0, 0, 0, 0, 0, 1};
        Assert.assertEquals(
                wireCloseCodeForInvalidFrame(neg64, 1_048_576),
                MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);

        // Payload exceeding maxPayloadBytes
        byte[] tooBig = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_BINARY, true, SAMPLE_MASK, new byte[17]);
        Assert.assertEquals(
                wireCloseCodeForInvalidFrame(tooBig, 16),
                MtlsWebSocketWireCodec.WS_CLOSE_MESSAGE_TOO_BIG);

        // Truncated frames at every boundary
        byte[][] truncated = new byte[][]{
                new byte[]{(byte) 0x81}, // missing b1
                new byte[]{(byte) 0x81, (byte) 0xFE, 0x00}, // truncated 16-bit len
                new byte[]{(byte) 0x81, (byte) 0xFF, 0, 0, 0, 0}, // truncated 64-bit len
                new byte[]{(byte) 0x81, (byte) 0x82, 0x01, 0x02}, // truncated mask
                new byte[]{(byte) 0x81, (byte) 0x84, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06} // truncated payload
        };
        for (byte[] bad : truncated) {
            Assert.expectThrows(
                    EOFException.class,
                    () -> MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(bad), 1024));
        }
    }

    @Test
    public void readRequiredByteAndReadExactBytesHandleChunkedStreamsAndEof() throws Exception {
        Assert.assertEquals(
                MtlsWebSocketWireCodec.readRequiredByte(new ByteArrayInputStream(new byte[]{(byte) 0xFF})),
                0xFF);
        Assert.assertThrows(
                EOFException.class,
                () -> MtlsWebSocketWireCodec.readRequiredByte(new ByteArrayInputStream(new byte[0])));

        Assert.assertEquals(
                MtlsWebSocketWireCodec.readExactBytes(new ByteArrayInputStream(new byte[0]), 0).length,
                0);

        byte[] expected = new byte[]{10, 20, 30, 40, 50};
        InputStream oneByteAtATime = new ByteArrayInputStream(expected) {
            @Override
            public synchronized int read(byte[] b, int off, int len) {
                return super.read(b, off, Math.min(1, len));
            }
        };
        Assert.assertEquals(MtlsWebSocketWireCodec.readExactBytes(oneByteAtATime, expected.length), expected);

        Assert.expectThrows(
                EOFException.class,
                () -> MtlsWebSocketWireCodec.readExactBytes(new ByteArrayInputStream(new byte[]{1, 2}), 3));
    }

    @Test
    public void closePayloadBuildAndParseRespectRfc6455Limit() {
        Assert.assertEquals(MtlsWebSocketWireCodec.parseCloseCode(null), MtlsWebSocketWireCodec.WS_CLOSE_NORMAL);
        Assert.assertEquals(MtlsWebSocketWireCodec.parseCloseCode(new byte[0]), MtlsWebSocketWireCodec.WS_CLOSE_NORMAL);
        Assert.assertEquals(MtlsWebSocketWireCodec.parseCloseCode(new byte[]{0x03}), MtlsWebSocketWireCodec.WS_CLOSE_NORMAL);
        Assert.assertEquals(MtlsWebSocketWireCodec.parseCloseCode(new byte[]{0x03, (byte) 0xEA}), 1002);

        byte[] emptyReason = MtlsWebSocketWireCodec.buildClosePayload(MtlsWebSocketWireCodec.WS_CLOSE_POLICY_VIOLATION, null);
        Assert.assertEquals(emptyReason.length, 2);
        Assert.assertEquals(MtlsWebSocketWireCodec.parseCloseCode(emptyReason), 1008);

        byte[] shortReason = MtlsWebSocketWireCodec.buildClosePayload(MtlsWebSocketWireCodec.WS_CLOSE_MESSAGE_TOO_BIG, "big");
        Assert.assertEquals(shortReason.length, 5);
        Assert.assertEquals(MtlsWebSocketWireCodec.parseCloseCode(shortReason), 1009);
        Assert.assertEquals(new String(shortReason, 2, 3, StandardCharsets.UTF_8), "big");

        byte[] capped = MtlsWebSocketWireCodec.buildClosePayload(4001, "x".repeat(200));
        Assert.assertEquals(capped.length, 125);
        Assert.assertEquals(MtlsWebSocketWireCodec.parseCloseCode(capped), 4001);
    }

    @Test
    public void readNextPayloadReassemblesFragmentsInterleavesControlFramesAndRejectsBadSequence() throws Exception {
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        stream.write(encodeClientFrame(false, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, utf8("hel")));
        stream.write(encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_PING, true, SAMPLE_MASK, utf8("p")));
        stream.write(encodeClientFrame(false, 0, MtlsWebSocketWireCodec.WS_OP_CONTINUATION, true, SAMPLE_MASK, utf8("lo ")));
        stream.write(encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_PONG, true, SAMPLE_MASK, new byte[0]));
        stream.write(encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_CONTINUATION, true, SAMPLE_MASK, utf8("ws")));
        stream.write(encodeClientFrame(
                true, 0, MtlsWebSocketWireCodec.WS_OP_CLOSE, true, SAMPLE_MASK,
                MtlsWebSocketWireCodec.buildClosePayload(1000, "bye")));

        RecordingCallbacks cb = new RecordingCallbacks();
        StubSocket socket = new StubSocket();
        ByteArrayInputStream in = new ByteArrayInputStream(stream.toByteArray());

        byte[] msg = MtlsWebSocketWireCodec.readNextPayload(in, socket, 0L, 1024, cb);
        Assert.assertEquals(new String(msg, StandardCharsets.UTF_8), "hello ws");
        Assert.assertEquals(cb.activities, 5);
        Assert.assertEquals(cb.pings.size(), 1);
        Assert.assertEquals(new String(cb.pings.get(0), StandardCharsets.UTF_8), "p");
        Assert.assertEquals(cb.pongs, 1);
        Assert.assertEquals(socket.lastTimeoutMs, -1);

        Assert.assertNull(MtlsWebSocketWireCodec.readNextPayload(in, socket, 0L, 1024, cb));
        Assert.assertEquals(cb.closes.size(), 1);
        Assert.assertEquals(MtlsWebSocketWireCodec.parseCloseCode(cb.closes.get(0)), 1000);
        // EOF after CLOSE
        Assert.assertNull(MtlsWebSocketWireCodec.readNextPayload(in, socket, 0L, 1024, cb));

        // New data frame before FIN
        ByteArrayOutputStream overlap = new ByteArrayOutputStream();
        overlap.write(encodeClientFrame(false, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, utf8("a")));
        overlap.write(encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, utf8("b")));
        MtlsWebSocketWireCodec.WireProtocolException exOverlap = Assert.expectThrows(
                MtlsWebSocketWireCodec.WireProtocolException.class,
                () -> MtlsWebSocketWireCodec.readNextPayload(
                        new ByteArrayInputStream(overlap.toByteArray()), socket, 0L, 1024, new RecordingCallbacks()));
        Assert.assertEquals(exOverlap.closeCode, MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);

        // Unexpected continuation
        byte[] orphanCont = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_CONTINUATION, true, SAMPLE_MASK, utf8("x"));
        MtlsWebSocketWireCodec.WireProtocolException exCont = Assert.expectThrows(
                MtlsWebSocketWireCodec.WireProtocolException.class,
                () -> MtlsWebSocketWireCodec.readNextPayload(
                        new ByteArrayInputStream(orphanCont), socket, 0L, 1024, new RecordingCallbacks()));
        Assert.assertEquals(exCont.closeCode, MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);

        // Fragmented message exceeding maxPayloadBytes
        ByteArrayOutputStream fragTooBig = new ByteArrayOutputStream();
        fragTooBig.write(encodeClientFrame(false, 0, MtlsWebSocketWireCodec.WS_OP_BINARY, true, SAMPLE_MASK, new byte[6]));
        fragTooBig.write(encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_CONTINUATION, true, SAMPLE_MASK, new byte[5]));
        MtlsWebSocketWireCodec.WireProtocolException exBig = Assert.expectThrows(
                MtlsWebSocketWireCodec.WireProtocolException.class,
                () -> MtlsWebSocketWireCodec.readNextPayload(
                        new ByteArrayInputStream(fragTooBig.toByteArray()), socket, 0L, 10, new RecordingCallbacks()));
        Assert.assertEquals(exBig.closeCode, MtlsWebSocketWireCodec.WS_CLOSE_MESSAGE_TOO_BIG);

        // Unsupported opcode
        byte[] badOp = encodeClientFrame(true, 0, 0x3, true, SAMPLE_MASK, new byte[]{1});
        MtlsWebSocketWireCodec.WireProtocolException exOp = Assert.expectThrows(
                MtlsWebSocketWireCodec.WireProtocolException.class,
                () -> MtlsWebSocketWireCodec.readNextPayload(
                        new ByteArrayInputStream(badOp), socket, 0L, 1024, new RecordingCallbacks()));
        Assert.assertEquals(exOp.closeCode, MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);
    }

    @Test
    public void applyRemainingDeadlineTimeoutEnforcesDeadlineAndClampsTimeout() throws Exception {
        StubSocket socket = new StubSocket();
        Assert.expectThrows(
                SocketTimeoutException.class,
                () -> MtlsWebSocketWireCodec.applyRemainingDeadlineTimeout(socket, System.nanoTime() - 5_000_000L));

        MtlsWebSocketWireCodec.applyRemainingDeadlineTimeout(socket, System.nanoTime() + 5_000_000_000L);
        Assert.assertTrue(socket.lastTimeoutMs >= 1 && socket.lastTimeoutMs <= 5_000);

        MtlsWebSocketWireCodec.applyRemainingDeadlineTimeout(socket, System.nanoTime() + Long.MAX_VALUE / 4L);
        Assert.assertEquals(socket.lastTimeoutMs, Integer.MAX_VALUE);

        // readNextPayload applies deadline when optionalDeadlineNanos > 0
        byte[] textFrame = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, utf8("ok"));
        byte[] out = MtlsWebSocketWireCodec.readNextPayload(
                new ByteArrayInputStream(textFrame),
                socket,
                System.nanoTime() + 2_000_000_000L,
                128,
                new RecordingCallbacks());
        Assert.assertEquals(new String(out, StandardCharsets.UTF_8), "ok");
        Assert.assertTrue(socket.lastTimeoutMs >= 1 && socket.lastTimeoutMs <= 2_000);
    }

    private static int wireCloseCodeForInvalidFrame(byte[] wire, int maxPayloadBytes) {
        MtlsWebSocketWireCodec.WireProtocolException ex = Assert.expectThrows(
                MtlsWebSocketWireCodec.WireProtocolException.class,
                () -> MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(wire), maxPayloadBytes));
        return ex.closeCode;
    }

    private static byte[] encodeClientFrame(
            boolean fin, int rsvBits, int opcode, boolean masked, byte[] maskKey, byte[] payload) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((fin ? 0x80 : 0) | (rsvBits & 0x70) | (opcode & 0x0F));
        int maskBit = masked ? 0x80 : 0;
        int len = payload.length;
        if (len <= 125) {
            out.write(maskBit | len);
        } else if (len <= 0xFFFF) {
            out.write(maskBit | 126);
            out.write((len >>> 8) & 0xFF);
            out.write(len & 0xFF);
        } else {
            out.write(maskBit | 127);
            long l = len;
            for (int shift = 56; shift >= 0; shift -= 8) {
                out.write((int) ((l >>> shift) & 0xFF));
            }
        }
        if (masked) {
            out.writeBytes(maskKey);
            for (int i = 0; i < len; i++) {
                out.write((payload[i] ^ maskKey[i & 0x03]) & 0xFF);
            }
        } else {
            out.writeBytes(payload);
        }
        return out.toByteArray();
    }

    private static byte[] patternedBytes(int len) {
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = (byte) ((i * 31 + 7) & 0xFF);
        }
        return out;
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static InputStream asciiStream(String s) {
        return new ByteArrayInputStream(s.getBytes(StandardCharsets.US_ASCII));
    }

    private static final class StubSocket extends Socket {
        int lastTimeoutMs = -1;

        @Override
        public void setSoTimeout(int timeout) {
            this.lastTimeoutMs = timeout;
        }
    }

    private static final class RecordingCallbacks implements MtlsWebSocketWireCodec.FrameCallbacks {
        int activities;
        int pongs;
        final List<byte[]> pings = new ArrayList<>();
        final List<byte[]> closes = new ArrayList<>();

        @Override
        public void onFrameActivity() {
            activities++;
        }

        @Override
        public void onPing(byte[] payload) {
            pings.add(payload);
        }

        @Override
        public void onPong() {
            pongs++;
        }

        @Override
        public void onClose(byte[] payload) {
            closes.add(payload);
        }
    }
}
