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
import org.assertj.core.api.Assertions;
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
        Assertions.assertThat(MtlsWsClientCodec.isEphemeralQuickTunnelHost(null)).isFalse();
        Assertions.assertThat(MtlsWsClientCodec.isEphemeralQuickTunnelHost("")).isFalse();
        Assertions.assertThat(MtlsWsClientCodec.isEphemeralQuickTunnelHost("trycloudflare.com")).isFalse();
        Assertions.assertThat(MtlsWsClientCodec.isEphemeralQuickTunnelHost("chaos.example.invalid")).isFalse();
        Assertions.assertThat(MtlsWsClientCodec.isEphemeralQuickTunnelHost("alpha-beta.trycloudflare.com")).isTrue();
        Assertions.assertThat(MtlsWsClientCodec.isEphemeralQuickTunnelHost("  ALPHA-BETA.TRYCLOUDFLARE.COM  ")).isTrue();
    }

    @Test
    public void testParseWssTarget() {
        MtlsWsClientCodec.ParsedWssTarget def =
                MtlsWsClientCodec.parseWssTarget("wss://term.example.invalid");
        Assertions.assertThat(def).isNotNull();
        Assertions.assertThat(def.host).isEqualTo("term.example.invalid");
        Assertions.assertThat(def.port).isEqualTo(443);
        Assertions.assertThat(def.path).isEqualTo(MtlsWsClientCodec.WS_PATH);

        MtlsWsClientCodec.ParsedWssTarget custom =
                MtlsWsClientCodec.parseWssTarget("https://term.example.invalid:8443/custom/ws");
        Assertions.assertThat(custom).isNotNull();
        Assertions.assertThat(custom.host).isEqualTo("term.example.invalid");
        Assertions.assertThat(custom.port).isEqualTo(8443);
        Assertions.assertThat(custom.path).isEqualTo("/custom/ws");

        MtlsWsClientCodec.ParsedWssTarget schemeRelative =
                MtlsWsClientCodec.parseWssTarget("//alpha-beta.trycloudflare.com/chaosterm/ws");
        Assertions.assertThat(schemeRelative).isNotNull();
        Assertions.assertThat(schemeRelative.host).isEqualTo("alpha-beta.trycloudflare.com");
        Assertions.assertThat(schemeRelative.port).isEqualTo(443);
        Assertions.assertThat(schemeRelative.path).isEqualTo("/chaosterm/ws");

        Assertions.assertThat(MtlsWsClientCodec.parseWssTarget(null)).isNull();
        Assertions.assertThat(MtlsWsClientCodec.parseWssTarget("   ")).isNull();
        Assertions.assertThat(MtlsWsClientCodec.parseWssTarget("ws://term.example.invalid/ws")).isNull();
        Assertions.assertThat(MtlsWsClientCodec.parseWssTarget("http://term.example.invalid/ws")).isNull();
        Assertions.assertThat(MtlsWsClientCodec.parseWssTarget("wss://api.trycloudflare.com/ws")).isNull();
        Assertions.assertThat(MtlsWsClientCodec.parseWssTarget("wss://bad host/ws")).isNull();
    }

    @Test
    public void testSplitUtf8CodepointSafeChunks() {
        Assertions.assertThat(MtlsWsClientCodec.splitUtf8CodepointSafeChunks(null, 8).isEmpty()).isTrue();
        Assertions.assertThat(MtlsWsClientCodec.splitUtf8CodepointSafeChunks(new byte[0], 8).isEmpty()).isTrue();

        byte[] small = "abc".getBytes(StandardCharsets.UTF_8);
        List<byte[]> single = MtlsWsClientCodec.splitUtf8CodepointSafeChunks(small, 16);
        Assertions.assertThat(single.size()).isEqualTo(1);
        Assertions.assertThat(single.get(0)).isEqualTo(small);

        // Mix 1-byte ASCII, 2-byte Arabic/Latin, 3-byte CJK, and 4-byte emoji.
        String mixed = "aéم中😀b🚀ع漢";
        byte[] utf8 = mixed.getBytes(StandardCharsets.UTF_8);
        for (int cap : new int[] {1, 4, 5, 6, 7}) {
            List<byte[]> chunks = MtlsWsClientCodec.splitUtf8CodepointSafeChunks(utf8, cap);
            int effectiveCap = Math.max(4, cap);
            ByteArrayOutputStream reassembled = new ByteArrayOutputStream();
            for (byte[] chunk : chunks) {
                Assertions.assertThat(chunk.length > 0 && chunk.length <= effectiveCap).isTrue();
                String decoded = new String(chunk, StandardCharsets.UTF_8);
                Assertions.assertThat(decoded.contains("\uFFFD")).as("%s", "Split UTF-8 codepoint for cap=" + cap).isFalse();
                reassembled.write(chunk, 0, chunk.length);
            }
            Assertions.assertThat(reassembled.toByteArray()).isEqualTo(utf8);
        }
    }

    @Test
    public void testBuildUpgradeRequest() {
        String defaultPathReq =
                MtlsWsClientCodec.buildUpgradeRequest("host.invalid", 443, null, "dGhlIHNhbXBsZQ==");
        Assertions.assertThat(defaultPathReq.startsWith("GET /chaosterm/ws HTTP/1.1\r\n")).isTrue();
        Assertions.assertThat(defaultPathReq.contains("Host: host.invalid:443\r\n")).isTrue();
        Assertions.assertThat(defaultPathReq.contains("Upgrade: websocket\r\n")).isTrue();
        Assertions.assertThat(defaultPathReq.contains("Connection: Upgrade\r\n")).isTrue();
        Assertions.assertThat(defaultPathReq.contains("Sec-WebSocket-Key: dGhlIHNhbXBsZQ==\r\n")).isTrue();
        Assertions.assertThat(defaultPathReq.contains("Sec-WebSocket-Version: 13\r\n")).isTrue();
        Assertions.assertThat(defaultPathReq.endsWith("Origin: https://chaos-terminal.automatest.org\r\n\r\n")).isTrue();

        String emptyPathReq =
                MtlsWsClientCodec.buildUpgradeRequest("host.invalid", 8443, "", "key==");
        Assertions.assertThat(emptyPathReq.startsWith("GET /chaosterm/ws HTTP/1.1\r\n")).isTrue();

        String customReq =
                MtlsWsClientCodec.buildUpgradeRequest("host.invalid", 8443, "/alt/ws", "key==");
        Assertions.assertThat(customReq.startsWith("GET /alt/ws HTTP/1.1\r\n")).isTrue();
    }

    @Test
    public void testReadUpgradeAcceptHeader() throws IOException {
        String ok =
                "HTTP/1.1 101 Switching Protocols\r\n"
                        + "Upgrade: websocket\r\n"
                        + "sec-websocket-accept:  s3pPLMBiTxaQ9kYGzzhZRbK+xOo=  \r\n"
                        + "\r\n";
        Assertions.assertThat(MtlsWsClientCodec.readUpgradeAcceptHeader(asciiStream(ok))).isEqualTo("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

        String missing =
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        Assertions.assertThat(MtlsWsClientCodec.readUpgradeAcceptHeader(asciiStream(missing))).isNull();

        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() ->
                        MtlsWsClientCodec.readUpgradeAcceptHeader(
                                asciiStream("HTTP/1.1 403 Forbidden\r\n\r\n")));
        try {
            MtlsWsClientCodec.readUpgradeAcceptHeader(
                    asciiStream("HTTP/1.1 202 Accepted\r\n\r\n"));
            Assertions.fail("HTTP 202 keep-alive must not complete a WebSocket upgrade");
        } catch (IOException expected) {
            Assertions.assertThat(expected.getMessage() != null && expected.getMessage().contains("202")).as("%s", expected.getMessage()).isTrue();
        }
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> MtlsWsClientCodec.readUpgradeAcceptHeader(new ByteArrayInputStream(new byte[0])));

        StringBuilder oversized = new StringBuilder("HTTP/1.1 101 Switching Protocols\r\n");
        String chunk = "a".repeat(6_000);
        for (int i = 0; i < 6; i++) {
            oversized.append("X-Pad-").append(i).append(": ").append(chunk).append("\r\n");
        }
        oversized.append("\r\n");
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> MtlsWsClientCodec.readUpgradeAcceptHeader(asciiStream(oversized.toString())));
    }

    @Test
    public void testReadHttpHeaderLineAndStreamHelpers() throws IOException {
        Assertions.assertThat(MtlsWsClientCodec.readHttpHeaderLine(new ByteArrayInputStream(new byte[0]))).isNull();
        Assertions.assertThat(MtlsWsClientCodec.readHttpHeaderLine(asciiStream("Header: value\r\nNext"))).isEqualTo("Header: value");
        Assertions.assertThat(MtlsWsClientCodec.readHttpHeaderLine(asciiStream("partial-eof"))).isEqualTo("partial-eof");

        String tooLong = "X-Long: " + "a".repeat(MtlsWsClientCodec.MAX_HTTP_HEADER_LINE_BYTES + 1);
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> MtlsWsClientCodec.readHttpHeaderLine(asciiStream(tooLong)));

        Assertions.assertThat(MtlsWsClientCodec.readByteStrict(new ByteArrayInputStream(new byte[] {(byte) 0xFE}))).isEqualTo(0xFE);
        Assertions.assertThatExceptionOfType(EOFException.class).isThrownBy(() -> MtlsWsClientCodec.readByteStrict(new ByteArrayInputStream(new byte[0])));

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
        Assertions.assertThat(target).isEqualTo(new byte[] {10, 20, 30, 40, 50});
        Assertions.assertThatExceptionOfType(EOFException.class).isThrownBy(() ->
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
        Assertions.assertThat(nullFrame[0] & 0xFF).isEqualTo(0x81);
        Assertions.assertThat(nullFrame[1] & 0xFF).isEqualTo(0x80);
        RecordingControlListener listener = new RecordingControlListener();
        MtlsWsClientCodec.WsFrame decodedNull =
                MtlsWsClientCodec.readNextCompleteMessage(
                        new ByteArrayInputStream(nullFrame), listener);
        Assertions.assertThat(decodedNull).isNotNull();
        Assertions.assertThat(decodedNull.opcode).isEqualTo(MtlsWsClientCodec.OPCODE_TEXT);
        Assertions.assertThat(decodedNull.payload.length).isEqualTo(0);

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
            Assertions.assertThat(wire[0] & 0xFF).isEqualTo(0x82);
            int expectedLenCode = len <= 125 ? len : (len <= 65_535 ? 126 : 127);
            Assertions.assertThat(wire[1] & 0xFF).isEqualTo(0x80 | expectedLenCode);

            MtlsWsClientCodec.WsFrame frame =
                    MtlsWsClientCodec.readNextCompleteMessage(
                            new ByteArrayInputStream(wire), new RecordingControlListener());
            Assertions.assertThat(frame).isNotNull();
            Assertions.assertThat(frame.opcode).isEqualTo(MtlsWsClientCodec.OPCODE_BINARY);
            Assertions.assertThat(frame.payload).isEqualTo(payload);
        }
    }

    @Test
    public void testReadNextCompleteMessageControlAndFragmentation() throws IOException {
        RecordingControlListener listener = new RecordingControlListener();
        Assertions.assertThat(MtlsWsClientCodec.readNextCompleteMessage(
                        new ByteArrayInputStream(new byte[0]), listener)).isNull();

        ByteArrayOutputStream closeStream = new ByteArrayOutputStream();
        writeServerFrame(closeStream, true, MtlsWsClientCodec.OPCODE_CLOSE, new byte[0]);
        Assertions.assertThat(MtlsWsClientCodec.readNextCompleteMessage(
                        new ByteArrayInputStream(closeStream.toByteArray()), listener)).isNull();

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
        Assertions.assertThat(msg).isNotNull();
        Assertions.assertThat(msg.opcode).isEqualTo(MtlsWsClientCodec.OPCODE_TEXT);
        Assertions.assertThat(new String(msg.payload, StandardCharsets.UTF_8)).isEqualTo("Hello World");
        Assertions.assertThat(fragListener.pings.size()).isEqualTo(1);
        Assertions.assertThat(new String(fragListener.pings.get(0), StandardCharsets.UTF_8)).isEqualTo("hb");
        Assertions.assertThat(fragListener.pongCount).isEqualTo(1);
        Assertions.assertThat(fragListener.inboundActivityCount).isEqualTo(8);

        // Unexpected continuation frame.
        ByteArrayOutputStream orphanCont = new ByteArrayOutputStream();
        writeServerFrame(orphanCont, true, MtlsWsClientCodec.OPCODE_CONTINUATION, new byte[] {1});
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() ->
                        MtlsWsClientCodec.readNextCompleteMessage(
                                new ByteArrayInputStream(orphanCont.toByteArray()),
                                new RecordingControlListener()));

        // New data frame while a fragmented message is open.
        ByteArrayOutputStream interleavedData = new ByteArrayOutputStream();
        writeServerFrame(interleavedData, false, MtlsWsClientCodec.OPCODE_TEXT, new byte[] {'a'});
        writeServerFrame(interleavedData, true, MtlsWsClientCodec.OPCODE_TEXT, new byte[] {'b'});
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() ->
                        MtlsWsClientCodec.readNextCompleteMessage(
                                new ByteArrayInputStream(interleavedData.toByteArray()),
                                new RecordingControlListener()));

        // Single frame exceeding 4 MiB cap and negative 64-bit length.
        byte[] overCap = new byte[] {(byte) 0x82, 127, 0, 0, 0, 0, 0, 0x40, 0, 0x01};
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() ->
                        MtlsWsClientCodec.readNextCompleteMessage(
                                new ByteArrayInputStream(overCap), new RecordingControlListener()));

        byte[] negativeLen =
                new byte[] {(byte) 0x82, 127, (byte) 0x80, 0, 0, 0, 0, 0, 0, 0x01};
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() ->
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
        Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() ->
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
