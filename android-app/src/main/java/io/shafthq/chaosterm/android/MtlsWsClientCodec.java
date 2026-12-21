package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.TransportRetryPolicy;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Pure, stateless RFC 6455 WebSocket frame/upgrade codec, WSS URI parser, and UTF-8
 * codepoint-safe chunker for {@link MtlsWsClient}.
 *
 * <p>Note: {@code computeExpectedWsAccept} intentionally remains in {@link MtlsWsClient} to keep
 * CodeQL alert #79 pinned to its documented location.
 */
final class MtlsWsClientCodec {

    static final String WS_PATH = "/chaosterm/ws";
    static final int MAX_FRAME_PAYLOAD_BYTES = 4 * 1024 * 1024;
    static final int MAX_HTTP_HEADER_BYTES = 32_768;
    static final int MAX_HTTP_HEADER_LINE_BYTES = 8_192;

    static final int OPCODE_CONTINUATION = 0x0;
    static final int OPCODE_TEXT = 0x1;
    static final int OPCODE_BINARY = 0x2;
    static final int OPCODE_CLOSE = 0x8;
    static final int OPCODE_PING = 0x9;
    static final int OPCODE_PONG = 0xA;

    private MtlsWsClientCodec() {}

    static final class ParsedWssTarget {
        final String host;
        final int port;
        final String path;

        ParsedWssTarget(String host, int port, String path) {
            this.host = host;
            this.port = port;
            this.path = path;
        }
    }

    static final class WsFrame {
        final int opcode;
        final byte[] payload;

        WsFrame(int opcode, byte[] payload) {
            this.opcode = opcode;
            this.payload = payload;
        }
    }

    interface FrameControlListener {
        void onInboundActivity();

        void onPing(byte[] payload);

        void onPong();
    }

    static boolean isEphemeralQuickTunnelHost(String host) {
        if (host == null) {
            return false;
        }
        return host.trim().toLowerCase(Locale.ROOT).endsWith(".trycloudflare.com");
    }

    static ParsedWssTarget parseWssTarget(String rawEndpoint) {
        String norm = PhoneDeviceGuard.normalizeInternetWssEndpoint(rawEndpoint);
        if (norm.isEmpty()) {
            return null;
        }
        try {
            URI uri = URI.create(norm);
            String h = uri.getHost();
            if (h == null || h.trim().isEmpty()) {
                return null;
            }
            int p = uri.getPort() > 0 ? uri.getPort() : 443;
            String path =
                    (uri.getRawPath() != null && !uri.getRawPath().isEmpty())
                            ? uri.getRawPath()
                            : WS_PATH;
            return new ParsedWssTarget(h.trim(), p, path);
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    static List<byte[]> splitUtf8CodepointSafeChunks(byte[] utf8, int maxChunkBytes) {
        if (utf8 == null || utf8.length == 0) {
            return Collections.emptyList();
        }
        int cap = Math.max(4, maxChunkBytes);
        if (utf8.length <= cap) {
            return Collections.singletonList(utf8);
        }
        List<byte[]> chunks = new ArrayList<>((utf8.length + cap - 1) / cap + 1);
        int offset = 0;
        while (offset < utf8.length) {
            int end = Math.min(utf8.length, offset + cap);
            if (end < utf8.length) {
                int minBacktrack = Math.max(offset + 1, end - 3);
                while (end > minBacktrack && (utf8[end] & 0xC0) == 0x80) {
                    end--;
                }
            }
            chunks.add(Arrays.copyOfRange(utf8, offset, end));
            offset = end;
        }
        return chunks;
    }

    static String buildUpgradeRequest(String host, int port, String path, String wsKey) {
        return "GET "
                + (path == null || path.isEmpty() ? WS_PATH : path)
                + " HTTP/1.1\r\n"
                + "Host: "
                + host
                + ":"
                + port
                + "\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: "
                + wsKey
                + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n"
                + "Origin: https://chaos-terminal.automatest.org\r\n\r\n";
    }

    static String readUpgradeAcceptHeader(InputStream in) throws IOException {
        String statusLine = readHttpHeaderLine(in);
        if (TransportRetryPolicy.isKeepAliveStatusLine(statusLine)) {
            drainHttpHeaders(in, statusLine);
            throw new IOException("Keep-alive accepted 202");
        }
        if (statusLine == null || !statusLine.startsWith("HTTP/1.1 101")) {
            throw new IOException("WebSocket upgrade rejected: " + statusLine);
        }

        String acceptHeader = null;
        String line;
        int totalHeaderBytes = statusLine.length();
        while ((line = readHttpHeaderLine(in)) != null && !line.isEmpty()) {
            totalHeaderBytes += line.length();
            if (totalHeaderBytes > MAX_HTTP_HEADER_BYTES) {
                throw new IOException("HTTP upgrade headers exceed 32 KiB safety cap");
            }
            int colon = line.indexOf(':');
            if (colon > 0) {
                String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                String val = line.substring(colon + 1).trim();
                if ("sec-websocket-accept".equals(name)) {
                    acceptHeader = val;
                }
            }
        }
        return acceptHeader;
    }

    private static void drainHttpHeaders(InputStream in, String statusLine) throws IOException {
        String line;
        int totalHeaderBytes = statusLine == null ? 0 : statusLine.length();
        while ((line = readHttpHeaderLine(in)) != null && !line.isEmpty()) {
            totalHeaderBytes += line.length();
            if (totalHeaderBytes > MAX_HTTP_HEADER_BYTES) {
                throw new IOException("HTTP upgrade headers exceed 32 KiB safety cap");
            }
        }
    }

    /**
     * Encodes and writes a single masked client-to-server RFC 6455 frame using caller-owned
     * scratch buffers for zero per-frame masking allocations. Caller must hold socket write lock.
     */
    static void writeMaskedFrame(
            OutputStream out,
            int opcode,
            byte[] payload,
            SecureRandom secureRandom,
            byte[] maskKeyScratch,
            byte[] maskScratchBuffer)
            throws IOException {
        byte[] data = payload == null ? new byte[0] : payload;
        secureRandom.nextBytes(maskKeyScratch);
        out.write(0x80 | (opcode & 0x0F));
        int len = data.length;
        if (len <= 125) {
            out.write(0x80 | len);
        } else if (len <= 65535) {
            out.write(0x80 | 126);
            out.write((len >>> 8) & 0xFF);
            out.write(len & 0xFF);
        } else {
            out.write(0x80 | 127);
            long longLen = len;
            for (int shift = 56; shift >= 0; shift -= 8) {
                out.write((int) ((longLen >>> shift) & 0xFFL));
            }
        }
        out.write(maskKeyScratch, 0, 4);
        int scratchLen = maskScratchBuffer.length;
        int offset = 0;
        while (offset < len) {
            int chunk = Math.min(scratchLen, len - offset);
            for (int i = 0; i < chunk; i++) {
                int srcIdx = offset + i;
                maskScratchBuffer[i] = (byte) (data[srcIdx] ^ maskKeyScratch[srcIdx & 3]);
            }
            out.write(maskScratchBuffer, 0, chunk);
            offset += chunk;
        }
        out.flush();
    }

    static WsFrame readNextCompleteMessage(InputStream in, FrameControlListener listener)
            throws IOException {
        ByteArrayOutputStream fragmentedBuffer = null;
        int fragmentedOpcode = -1;

        while (true) {
            int b0 = in.read();
            if (b0 == -1) {
                return null;
            }
            int b1 = readByteStrict(in);
            listener.onInboundActivity();

            boolean fin = (b0 & 0x80) != 0;
            int opcode = b0 & 0x0F;
            boolean masked = (b1 & 0x80) != 0;
            long payloadLen = b1 & 0x7F;

            if (payloadLen == 126) {
                payloadLen = ((readByteStrict(in) & 0xFF) << 8) | (readByteStrict(in) & 0xFF);
            } else if (payloadLen == 127) {
                payloadLen = 0L;
                for (int i = 0; i < 8; i++) {
                    payloadLen = (payloadLen << 8) | (readByteStrict(in) & 0xFFL);
                }
            }

            if (payloadLen < 0 || payloadLen > MAX_FRAME_PAYLOAD_BYTES) {
                throw new IOException("WebSocket frame exceeds 4 MiB safety cap");
            }

            byte[] maskKey = null;
            if (masked) {
                maskKey = new byte[4];
                readFully(in, maskKey);
            }

            byte[] framePayload = new byte[(int) payloadLen];
            if (payloadLen > 0) {
                readFully(in, framePayload);
                if (masked && maskKey != null) {
                    for (int i = 0; i < framePayload.length; i++) {
                        framePayload[i] = (byte) (framePayload[i] ^ maskKey[i & 3]);
                    }
                }
            }
            listener.onInboundActivity();

            if (opcode == OPCODE_CLOSE) {
                return null;
            }
            if (opcode == OPCODE_PING) {
                listener.onPing(framePayload);
                continue;
            }
            if (opcode == OPCODE_PONG) {
                listener.onPong();
                continue;
            }

            if (opcode == OPCODE_CONTINUATION) {
                if (fragmentedBuffer == null) {
                    throw new IOException("Unexpected WebSocket continuation frame");
                }
                // Retain lock block to satisfy CodeQL java/toctou-race-condition (#67) on size()+write().
                synchronized (fragmentedBuffer) {
                    if (fragmentedBuffer.size() + framePayload.length > MAX_FRAME_PAYLOAD_BYTES) {
                        throw new IOException("Fragmented WebSocket message exceeds 4 MiB cap");
                    }
                    fragmentedBuffer.write(framePayload);
                    if (fin) {
                        return new WsFrame(fragmentedOpcode, fragmentedBuffer.toByteArray());
                    }
                }
            } else {
                if (fragmentedBuffer != null) {
                    throw new IOException(
                            "Expected continuation frame before starting new WebSocket message");
                }
                if (fin) {
                    return new WsFrame(opcode, framePayload);
                }
                fragmentedOpcode = opcode;
                int initialCap =
                        (int) Math.min(Math.max((long) framePayload.length * 2L, 256L), 65_536L);
                fragmentedBuffer = new ByteArrayOutputStream(initialCap);
                fragmentedBuffer.write(framePayload);
            }
        }
    }

    static String readHttpHeaderLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(128);
        int prev = -1;
        while (true) {
            int cur = in.read();
            if (cur == -1) {
                return buf.size() == 0
                        ? null
                        : new String(buf.toByteArray(), StandardCharsets.US_ASCII);
            }
            if (prev == '\r' && cur == '\n') {
                byte[] bytes = buf.toByteArray();
                return new String(bytes, 0, bytes.length - 1, StandardCharsets.US_ASCII);
            }
            buf.write(cur);
            if (buf.size() > MAX_HTTP_HEADER_LINE_BYTES) {
                throw new IOException("HTTP upgrade header line too long");
            }
            prev = cur;
        }
    }

    static int readByteStrict(InputStream in) throws IOException {
        int b = in.read();
        if (b == -1) {
            throw new EOFException("Unexpected EOF on mTLS WebSocket stream");
        }
        return b;
    }

    static void readFully(InputStream in, byte[] target) throws IOException {
        int offset = 0;
        while (offset < target.length) {
            int n = in.read(target, offset, target.length - offset);
            if (n < 0) {
                throw new EOFException("Unexpected EOF while reading WebSocket frame payload");
            }
            offset += n;
        }
    }
}
