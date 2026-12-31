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
import org.assertj.core.api.Assertions;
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
        Assertions.assertThat(MtlsWebSocketServer.RFC6455_ACCEPT_GUID).isEqualTo("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        Assertions.assertThat(MtlsWebSocketServer.computeSecWebSocketAccept(RFC6455_SAMPLE_KEY)).isEqualTo(RFC6455_SAMPLE_ACCEPT);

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
        Assertions.assertThat(resp).isEqualTo("HTTP/1.1 101 Switching Protocols\r\n"
                        + "Upgrade: websocket\r\n"
                        + "Connection: Upgrade\r\n"
                        + "Sec-WebSocket-Accept: " + RFC6455_SAMPLE_ACCEPT + "\r\n\r\n");
    }

    @Test
    public void hexAndSecWebSocketKeyValidatorsCheckBoundaries() {
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidHexAtLeast(null, 4)).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidHexAtLeast("", 2)).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidHexAtLeast("", 0)).isTrue();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidHexAtLeast("abc", 2)).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidHexAtLeast("ab", 4)).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidHexAtLeast("abcdgh", 4)).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidHexAtLeast("ab cd", 4)).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidHexAtLeast("  09aBfF  ", 6)).isTrue();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidHexAtLeast("00", 2)).isTrue();

        Assertions.assertThat(MtlsWebSocketWireCodec.isValidSecWebSocketKey(null)).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidSecWebSocketKey("   ")).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidSecWebSocketKey("not!base64")).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidSecWebSocketKey(Base64.getEncoder().encodeToString(new byte[15]))).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidSecWebSocketKey(Base64.getEncoder().encodeToString(new byte[17]))).isFalse();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidSecWebSocketKey(RFC6455_SAMPLE_KEY)).isTrue();
        Assertions.assertThat(MtlsWebSocketWireCodec.isValidSecWebSocketKey("  " + RFC6455_SAMPLE_KEY + " ")).isTrue();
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
        Assertions.assertThat(new String(read, StandardCharsets.US_ASCII)).isEqualTo(headers);
        Assertions.assertThat(in.readAllBytes()).isEqualTo(trailing);

        // State machine edge: repeated CR before CRLFCRLF
        String repeatedCr = "A: B\r\r\n\r\r\n\r\n";
        byte[] readCr = MtlsWebSocketWireCodec.readHttpHeadersBounded(asciiStream(repeatedCr), 64, 32);
        Assertions.assertThat(new String(readCr, StandardCharsets.US_ASCII)).isEqualTo(repeatedCr);

        // Total byte cap exceeded
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readHttpHeadersBounded(
                        asciiStream(headers), headers.length() - 1, 64)).actual();

        // Single line cap exceeded
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readHttpHeadersBounded(
                        asciiStream(headers), 128, "GET / HTTP/1.1".length() - 1)).actual();

        // EOF before terminator
        Assertions.assertThatExceptionOfType(EOFException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readHttpHeadersBounded(
                        asciiStream("GET / HTTP/1.1\r\nHost: a\r\n"), 128, 64)).actual();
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
            Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> MtlsWebSocketWireCodec.performHttpWebSocketUpgrade(
                            asciiStream(bad), out, 4096, 1024, MtlsWebSocketServer::computeSecWebSocketAccept)).actual();
            Assertions.assertThat(out.toString(StandardCharsets.US_ASCII).startsWith("HTTP/1.1 400 Bad Request\r\n")).as("%s", "Expected 400 response for: " + bad).isTrue();
        }
    }

    @Test
    public void writeRawServerFrameEncodes7Bit16BitAnd64BitLengths() throws Exception {
        for (int len : new int[]{0, 1, 125, 126, 65_535, 65_536}) {
            byte[] payload = patternedBytes(len);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            MtlsWebSocketWireCodec.writeRawServerFrame(out, MtlsWebSocketWireCodec.WS_OP_BINARY, payload);
            byte[] wire = out.toByteArray();

            Assertions.assertThat(wire[0] & 0xFF).isEqualTo(0x82); // FIN=1, RSV=0, BINARY=2
            Assertions.assertThat(wire[1] & 0x80).isEqualTo(0); // server frame unmasked
            int headerLen;
            if (len <= 125) {
                Assertions.assertThat(wire[1] & 0x7F).isEqualTo(len);
                headerLen = 2;
            } else if (len <= 0xFFFF) {
                Assertions.assertThat(wire[1] & 0x7F).isEqualTo(126);
                Assertions.assertThat(((wire[2] & 0xFF) << 8) | (wire[3] & 0xFF)).isEqualTo(len);
                headerLen = 4;
            } else {
                Assertions.assertThat(wire[1] & 0x7F).isEqualTo(127);
                long decodedLen = 0L;
                for (int i = 0; i < 8; i++) {
                    decodedLen = (decodedLen << 8) | (wire[2 + i] & 0xFFL);
                }
                Assertions.assertThat(decodedLen).isEqualTo(len);
                headerLen = 10;
            }
            Assertions.assertThat(wire.length).isEqualTo(headerLen + len);
            Assertions.assertThat(Arrays.copyOfRange(wire, headerLen, wire.length)).isEqualTo(payload);
        }
    }

    @Test
    public void readSingleRfc6455FrameDecodesMasked7Bit16BitAnd64BitPayloads() throws Exception {
        Assertions.assertThat(MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(new byte[0]), 128)).isNull();

        for (int len : new int[]{0, 1, 125, 126, 65_535, 65_536}) {
            byte[] payload = patternedBytes(len);
            byte[] encoded = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, payload);
            MtlsWebSocketWireCodec.RawWsFrame frame =
                    MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(encoded), 1_048_576);
            Assertions.assertThat(frame).isNotNull();
            Assertions.assertThat(frame.fin()).isTrue();
            Assertions.assertThat(frame.opcode()).isEqualTo(MtlsWebSocketWireCodec.WS_OP_TEXT);
            Assertions.assertThat(frame.payload()).isEqualTo(payload);
        }

        // Non-FIN data frame preserved
        byte[] frag = encodeClientFrame(
                false, 0, MtlsWebSocketWireCodec.WS_OP_BINARY, true, SAMPLE_MASK, new byte[]{1, 2, 3});
        MtlsWebSocketWireCodec.RawWsFrame fragFrame =
                MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(frag), 128);
        Assertions.assertThat(fragFrame).isNotNull();
        Assertions.assertThat(fragFrame.fin()).isFalse();
        Assertions.assertThat(fragFrame.opcode()).isEqualTo(MtlsWebSocketWireCodec.WS_OP_BINARY);
        Assertions.assertThat(fragFrame.payload()).isEqualTo(new byte[]{1, 2, 3});

        // Max valid control frame (125 bytes, FIN=1)
        byte[] maxPing = patternedBytes(125);
        byte[] pingWire = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_PING, true, SAMPLE_MASK, maxPing);
        MtlsWebSocketWireCodec.RawWsFrame pingFrame =
                MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(pingWire), 1024);
        Assertions.assertThat(pingFrame).isNotNull();
        Assertions.assertThat(pingFrame.opcode()).isEqualTo(MtlsWebSocketWireCodec.WS_OP_PING);
        Assertions.assertThat(pingFrame.payload()).isEqualTo(maxPing);
    }

    @Test
    public void readSingleRfc6455FrameRejectsProtocolViolationsOversizedAndTruncatedFrames() {
        // Non-zero RSV bits
        for (int rsv : new int[]{0x10, 0x20, 0x40}) {
            byte[] wire = encodeClientFrame(true, rsv, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, new byte[]{1});
            Assertions.assertThat(wireCloseCodeForInvalidFrame(wire, 1024)).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);
        }
        // Unmasked client frame
        byte[] unmasked = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, false, SAMPLE_MASK, new byte[]{1});
        Assertions.assertThat(wireCloseCodeForInvalidFrame(unmasked, 1024)).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);

        // Fragmented and oversized control frames
        for (int op : new int[]{
                MtlsWebSocketWireCodec.WS_OP_CLOSE,
                MtlsWebSocketWireCodec.WS_OP_PING,
                MtlsWebSocketWireCodec.WS_OP_PONG}) {
            byte[] wire = encodeClientFrame(false, 0, op, true, SAMPLE_MASK, new byte[]{1});
            Assertions.assertThat(wireCloseCodeForInvalidFrame(wire, 1024)).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);

            byte[] oversizedCtrl = encodeClientFrame(true, 0, op, true, SAMPLE_MASK, new byte[126]);
            Assertions.assertThat(wireCloseCodeForInvalidFrame(oversizedCtrl, 1024)).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);
        }

        // Negative 64-bit payload length (high bit set)
        byte[] neg64 = new byte[]{(byte) 0x82, (byte) 0xFF, (byte) 0x80, 0, 0, 0, 0, 0, 0, 1};
        Assertions.assertThat(wireCloseCodeForInvalidFrame(neg64, 1_048_576)).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);

        // Payload exceeding maxPayloadBytes
        byte[] tooBig = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_BINARY, true, SAMPLE_MASK, new byte[17]);
        Assertions.assertThat(wireCloseCodeForInvalidFrame(tooBig, 16)).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_MESSAGE_TOO_BIG);

        // Truncated frames at every boundary
        byte[][] truncated = new byte[][]{
                new byte[]{(byte) 0x81}, // missing b1
                new byte[]{(byte) 0x81, (byte) 0xFE, 0x00}, // truncated 16-bit len
                new byte[]{(byte) 0x81, (byte) 0xFF, 0, 0, 0, 0}, // truncated 64-bit len
                new byte[]{(byte) 0x81, (byte) 0x82, 0x01, 0x02}, // truncated mask
                new byte[]{(byte) 0x81, (byte) 0x84, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06} // truncated payload
        };
        for (byte[] bad : truncated) {
            Assertions.assertThatExceptionOfType(EOFException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(bad), 1024)).actual();
        }
    }

    @Test
    public void readRequiredByteAndReadExactBytesHandleChunkedStreamsAndEof() throws Exception {
        Assertions.assertThat(MtlsWebSocketWireCodec.readRequiredByte(new ByteArrayInputStream(new byte[]{(byte) 0xFF}))).isEqualTo(0xFF);
        Assertions.assertThatExceptionOfType(EOFException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readRequiredByte(new ByteArrayInputStream(new byte[0])));

        Assertions.assertThat(MtlsWebSocketWireCodec.readExactBytes(new ByteArrayInputStream(new byte[0]), 0).length).isEqualTo(0);

        byte[] expected = new byte[]{10, 20, 30, 40, 50};
        InputStream oneByteAtATime = new ByteArrayInputStream(expected) {
            @Override
            public synchronized int read(byte[] b, int off, int len) {
                return super.read(b, off, Math.min(1, len));
            }
        };
        Assertions.assertThat(MtlsWebSocketWireCodec.readExactBytes(oneByteAtATime, expected.length)).isEqualTo(expected);

        Assertions.assertThatExceptionOfType(EOFException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readExactBytes(new ByteArrayInputStream(new byte[]{1, 2}), 3)).actual();
    }

    @Test
    public void closePayloadBuildAndParseRespectRfc6455Limit() {
        Assertions.assertThat(MtlsWebSocketWireCodec.parseCloseCode(null)).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_NORMAL);
        Assertions.assertThat(MtlsWebSocketWireCodec.parseCloseCode(new byte[0])).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_NORMAL);
        Assertions.assertThat(MtlsWebSocketWireCodec.parseCloseCode(new byte[]{0x03})).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_NORMAL);
        Assertions.assertThat(MtlsWebSocketWireCodec.parseCloseCode(new byte[]{0x03, (byte) 0xEA})).isEqualTo(1002);

        byte[] emptyReason = MtlsWebSocketWireCodec.buildClosePayload(MtlsWebSocketWireCodec.WS_CLOSE_POLICY_VIOLATION, null);
        Assertions.assertThat(emptyReason.length).isEqualTo(2);
        Assertions.assertThat(MtlsWebSocketWireCodec.parseCloseCode(emptyReason)).isEqualTo(1008);

        byte[] shortReason = MtlsWebSocketWireCodec.buildClosePayload(MtlsWebSocketWireCodec.WS_CLOSE_MESSAGE_TOO_BIG, "big");
        Assertions.assertThat(shortReason.length).isEqualTo(5);
        Assertions.assertThat(MtlsWebSocketWireCodec.parseCloseCode(shortReason)).isEqualTo(1009);
        Assertions.assertThat(new String(shortReason, 2, 3, StandardCharsets.UTF_8)).isEqualTo("big");

        byte[] capped = MtlsWebSocketWireCodec.buildClosePayload(4001, "x".repeat(200));
        Assertions.assertThat(capped.length).isEqualTo(125);
        Assertions.assertThat(MtlsWebSocketWireCodec.parseCloseCode(capped)).isEqualTo(4001);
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
        Assertions.assertThat(new String(msg, StandardCharsets.UTF_8)).isEqualTo("hello ws");
        Assertions.assertThat(cb.activities).isEqualTo(5);
        Assertions.assertThat(cb.pings.size()).isEqualTo(1);
        Assertions.assertThat(new String(cb.pings.get(0), StandardCharsets.UTF_8)).isEqualTo("p");
        Assertions.assertThat(cb.pongs).isEqualTo(1);
        Assertions.assertThat(socket.lastTimeoutMs).isEqualTo(-1);

        Assertions.assertThat(MtlsWebSocketWireCodec.readNextPayload(in, socket, 0L, 1024, cb)).isNull();
        Assertions.assertThat(cb.closes.size()).isEqualTo(1);
        Assertions.assertThat(MtlsWebSocketWireCodec.parseCloseCode(cb.closes.get(0))).isEqualTo(1000);
        // EOF after CLOSE
        Assertions.assertThat(MtlsWebSocketWireCodec.readNextPayload(in, socket, 0L, 1024, cb)).isNull();

        // New data frame before FIN
        ByteArrayOutputStream overlap = new ByteArrayOutputStream();
        overlap.write(encodeClientFrame(false, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, utf8("a")));
        overlap.write(encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, utf8("b")));
        MtlsWebSocketWireCodec.WireProtocolException exOverlap = Assertions.assertThatExceptionOfType(MtlsWebSocketWireCodec.WireProtocolException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readNextPayload(
                        new ByteArrayInputStream(overlap.toByteArray()), socket, 0L, 1024, new RecordingCallbacks())).actual();
        Assertions.assertThat(exOverlap.closeCode).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);

        // Unexpected continuation
        byte[] orphanCont = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_CONTINUATION, true, SAMPLE_MASK, utf8("x"));
        MtlsWebSocketWireCodec.WireProtocolException exCont = Assertions.assertThatExceptionOfType(MtlsWebSocketWireCodec.WireProtocolException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readNextPayload(
                        new ByteArrayInputStream(orphanCont), socket, 0L, 1024, new RecordingCallbacks())).actual();
        Assertions.assertThat(exCont.closeCode).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);

        // Fragmented message exceeding maxPayloadBytes
        ByteArrayOutputStream fragTooBig = new ByteArrayOutputStream();
        fragTooBig.write(encodeClientFrame(false, 0, MtlsWebSocketWireCodec.WS_OP_BINARY, true, SAMPLE_MASK, new byte[6]));
        fragTooBig.write(encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_CONTINUATION, true, SAMPLE_MASK, new byte[5]));
        MtlsWebSocketWireCodec.WireProtocolException exBig = Assertions.assertThatExceptionOfType(MtlsWebSocketWireCodec.WireProtocolException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readNextPayload(
                        new ByteArrayInputStream(fragTooBig.toByteArray()), socket, 0L, 10, new RecordingCallbacks())).actual();
        Assertions.assertThat(exBig.closeCode).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_MESSAGE_TOO_BIG);

        // Unsupported opcode
        byte[] badOp = encodeClientFrame(true, 0, 0x3, true, SAMPLE_MASK, new byte[]{1});
        MtlsWebSocketWireCodec.WireProtocolException exOp = Assertions.assertThatExceptionOfType(MtlsWebSocketWireCodec.WireProtocolException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readNextPayload(
                        new ByteArrayInputStream(badOp), socket, 0L, 1024, new RecordingCallbacks())).actual();
        Assertions.assertThat(exOp.closeCode).isEqualTo(MtlsWebSocketWireCodec.WS_CLOSE_PROTOCOL_ERROR);
    }

    @Test
    public void applyRemainingDeadlineTimeoutEnforcesDeadlineAndClampsTimeout() throws Exception {
        StubSocket socket = new StubSocket();
        Assertions.assertThatExceptionOfType(SocketTimeoutException.class).isThrownBy(() -> MtlsWebSocketWireCodec.applyRemainingDeadlineTimeout(socket, System.nanoTime() - 5_000_000L)).actual();

        MtlsWebSocketWireCodec.applyRemainingDeadlineTimeout(socket, System.nanoTime() + 5_000_000_000L);
        Assertions.assertThat(socket.lastTimeoutMs >= 1 && socket.lastTimeoutMs <= 5_000).isTrue();

        MtlsWebSocketWireCodec.applyRemainingDeadlineTimeout(socket, System.nanoTime() + Long.MAX_VALUE / 4L);
        Assertions.assertThat(socket.lastTimeoutMs).isEqualTo(Integer.MAX_VALUE);

        // readNextPayload applies deadline when optionalDeadlineNanos > 0
        byte[] textFrame = encodeClientFrame(true, 0, MtlsWebSocketWireCodec.WS_OP_TEXT, true, SAMPLE_MASK, utf8("ok"));
        byte[] out = MtlsWebSocketWireCodec.readNextPayload(
                new ByteArrayInputStream(textFrame),
                socket,
                System.nanoTime() + 2_000_000_000L,
                128,
                new RecordingCallbacks());
        Assertions.assertThat(new String(out, StandardCharsets.UTF_8)).isEqualTo("ok");
        Assertions.assertThat(socket.lastTimeoutMs >= 1 && socket.lastTimeoutMs <= 2_000).isTrue();
    }

    private static int wireCloseCodeForInvalidFrame(byte[] wire, int maxPayloadBytes) {
        MtlsWebSocketWireCodec.WireProtocolException ex = Assertions.assertThatExceptionOfType(MtlsWebSocketWireCodec.WireProtocolException.class).isThrownBy(() -> MtlsWebSocketWireCodec.readSingleRfc6455Frame(new ByteArrayInputStream(wire), maxPayloadBytes)).actual();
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

    @Test
    public void performHttpUpgradeOrHealthServesJsonHealthAndPreservesWsUpgrade() throws Exception {
        String healthReq = "GET /health HTTP/1.1\r\nHost: 127.0.0.1:9443\r\nConnection: close\r\n\r\n";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        MtlsWebSocketWireCodec.HttpHandshakeOutcome outcome =
                MtlsWebSocketWireCodec.performHttpUpgradeOrHealth(
                        asciiStream(healthReq),
                        out,
                        4096,
                        1024,
                        MtlsWebSocketServer::computeSecWebSocketAccept,
                        () -> "{\"status\":\"ok\",\"healthy\":true,\"version\":\"3.20261230.0\"}");
        Assertions.assertThat(outcome).isEqualTo(MtlsWebSocketWireCodec.HttpHandshakeOutcome.HEALTH_RESPONDED);
        String resp = out.toString(StandardCharsets.UTF_8);
        Assertions.assertThat(resp).startsWith("HTTP/1.1 200 OK\r\n");
        Assertions.assertThat(resp).contains("Content-Type: application/json; charset=utf-8\r\n");
        Assertions.assertThat(resp).contains("Cache-Control: no-store\r\n");
        Assertions.assertThat(resp).endsWith("{\"status\":\"ok\",\"healthy\":true,\"version\":\"3.20261230.0\"}");

        // Non-health request without Upgrade header still fails with 400 Bad Request.
        ByteArrayOutputStream badOut = new ByteArrayOutputStream();
        Assertions.assertThatExceptionOfType(IOException.class)
                .isThrownBy(() -> MtlsWebSocketWireCodec.performHttpUpgradeOrHealth(
                        asciiStream("GET /not-health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
                        badOut,
                        4096,
                        1024,
                        MtlsWebSocketServer::computeSecWebSocketAccept,
                        () -> "{\"status\":\"ok\"}"));
        Assertions.assertThat(badOut.toString(StandardCharsets.US_ASCII)).startsWith("HTTP/1.1 400 Bad Request\r\n");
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
