package io.shafthq.chaosterm.server;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Serial;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;

/**
 * Pure, stateless RFC 6455 HTTP/1.1 WebSocket upgrade parser, frame reader/writer,
 * fragmentation reassembler, and hex validator for {@link MtlsWebSocketServer}.
 *
 * <p>Note: {@code computeSecWebSocketAccept} intentionally remains in {@link MtlsWebSocketServer}
 * to keep CodeQL alert #80 pinned to its documented location.
 */
final class MtlsWebSocketWireCodec {

    static final int WS_OP_CONTINUATION = 0x0;
    static final int WS_OP_TEXT = 0x1;
    static final int WS_OP_BINARY = 0x2;
    static final int WS_OP_CLOSE = 0x8;
    static final int WS_OP_PING = 0x9;
    static final int WS_OP_PONG = 0xA;

    static final int WS_CLOSE_NORMAL = 1000;
    static final int WS_CLOSE_PROTOCOL_ERROR = 1002;
    static final int WS_CLOSE_POLICY_VIOLATION = 1008;
    static final int WS_CLOSE_MESSAGE_TOO_BIG = 1009;

    private MtlsWebSocketWireCodec() {}

    static final class WireProtocolException extends IOException {
        @Serial
        private static final long serialVersionUID = 1L;

        final int closeCode;

        WireProtocolException(int closeCode, String message) {
            super(message);
            this.closeCode = closeCode;
        }
    }

    record RawWsFrame(boolean fin, int opcode, byte[] payload) {}

    interface FrameCallbacks {
        void onFrameActivity();

        void onPing(byte[] payload) throws IOException;

        void onPong();

        void onClose(byte[] payload);
    }

    static boolean isValidHexAtLeast(String raw, int minChars) {
        if (raw == null) {
            return false;
        }
        String s = raw.trim();
        if (s.length() < minChars || (s.length() & 1) != 0) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean hex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    static void applyRemainingDeadlineTimeout(Socket sock, long deadlineNanos) throws IOException {
        long remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime());
        if (remainingMs <= 0) {
            throw new SocketTimeoutException("AUTH_HELLO deadline elapsed");
        }
        sock.setSoTimeout((int) Math.min(Integer.MAX_VALUE, Math.max(1L, remainingMs)));
    }

    enum HttpHandshakeOutcome {
        WEBSOCKET_UPGRADED,
        HEALTH_RESPONDED
    }

    static void performHttpWebSocketUpgrade(
            InputStream in,
            OutputStream out,
            int maxHeaderBytes,
            int maxHeaderLineBytes,
            UnaryOperator<String> acceptKeyFn)
            throws IOException {
        performHttpUpgradeOrHealth(in, out, maxHeaderBytes, maxHeaderLineBytes, acceptKeyFn, null);
    }

    static HttpHandshakeOutcome performHttpUpgradeOrHealth(
            InputStream in,
            OutputStream out,
            int maxHeaderBytes,
            int maxHeaderLineBytes,
            UnaryOperator<String> acceptKeyFn,
            Supplier<String> healthJsonSupplier)
            throws IOException {
        byte[] rawHeaderBytes = readHttpHeadersBounded(in, maxHeaderBytes, maxHeaderLineBytes);
        String headerBlock = new String(rawHeaderBytes, StandardCharsets.US_ASCII);
        String[] lines = headerBlock.split("\r\n");
        if (lines.length == 0) {
            throw new IOException("Empty HTTP Upgrade request");
        }
        String[] reqParts = lines[0].split(" ");
        if (reqParts.length < 3 || !"GET".equals(reqParts[0]) || !reqParts[2].startsWith("HTTP/1.1")) {
            writeHttpBadRequest(out, "400 Bad Request");
            throw new IOException("Invalid WebSocket HTTP Upgrade request line: " + lines[0]);
        }

        Map<String, String> headers = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.isEmpty()) {
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            headers.merge(name, value, (a, b) -> a + ", " + b);
        }

        String requestTarget = reqParts[1];
        String upgrade = headers.getOrDefault("upgrade", "");
        if (healthJsonSupplier != null
                && upgrade.isBlank()
                && ("/health".equals(requestTarget) || requestTarget.startsWith("/health?"))) {
            String body = healthJsonSupplier.get();
            byte[] bodyBytes = (body == null ? "{}" : body).getBytes(StandardCharsets.UTF_8);
            String resp = "HTTP/1.1 200 OK\r\n"
                    + "Content-Type: application/json; charset=utf-8\r\n"
                    + "Cache-Control: no-store\r\n"
                    + "Connection: close\r\n"
                    + "Content-Length: " + bodyBytes.length + "\r\n\r\n";
            out.write(resp.getBytes(StandardCharsets.US_ASCII));
            out.write(bodyBytes);
            out.flush();
            return HttpHandshakeOutcome.HEALTH_RESPONDED;
        }

        String connection = headers.getOrDefault("connection", "");
        String wsVersion = headers.getOrDefault("sec-websocket-version", "");
        String wsKey = headers.get("sec-websocket-key");

        boolean validUpgrade = "websocket".equalsIgnoreCase(upgrade.trim());
        boolean validConnection = Arrays.stream(connection.split(","))
                .map(String::trim)
                .anyMatch(tok -> "upgrade".equalsIgnoreCase(tok));
        boolean validVersion = "13".equals(wsVersion.trim());
        boolean validKey = isValidSecWebSocketKey(wsKey);

        if (!validUpgrade || !validConnection || !validVersion || !validKey) {
            writeHttpBadRequest(out, "400 Bad Request");
            throw new IOException("Malformed RFC 6455 Upgrade headers");
        }

        String acceptKey = acceptKeyFn.apply(wsKey.trim());
        String response = "HTTP/1.1 101 Switching Protocols\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: " + acceptKey + "\r\n\r\n";
        out.write(response.getBytes(StandardCharsets.US_ASCII));
        out.flush();
        return HttpHandshakeOutcome.WEBSOCKET_UPGRADED;
    }

    static boolean isValidSecWebSocketKey(String wsKey) {
        if (wsKey == null || wsKey.isBlank()) {
            return false;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(wsKey.trim());
            return decoded.length == 16;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static void writeHttpBadRequest(OutputStream out, String status) throws IOException {
        String resp = "HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        out.write(resp.getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    static byte[] readHttpHeadersBounded(InputStream in, int maxTotalBytes, int maxLineBytes)
            throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(512);
        int state = 0; // matches \r\n\r\n
        int currentLineLen = 0;
        while (buf.size() < maxTotalBytes) {
            int b = in.read();
            if (b == -1) {
                throw new EOFException("EOF while reading HTTP Upgrade headers");
            }
            buf.write(b);
            if (b == '\n') {
                currentLineLen = 0;
            } else if (b != '\r') {
                currentLineLen++;
                if (currentLineLen > maxLineBytes) {
                    throw new IOException("HTTP Upgrade header line exceeded " + maxLineBytes + " bytes");
                }
            }
            state = switch (state) {
                case 0 -> (b == '\r') ? 1 : 0;
                case 1 -> (b == '\n') ? 2 : ((b == '\r') ? 1 : 0);
                case 2 -> (b == '\r') ? 3 : 0;
                case 3 -> (b == '\n') ? 4 : ((b == '\r') ? 1 : 0);
                default -> 0;
            };
            if (state == 4) {
                return buf.toByteArray();
            }
        }
        throw new IOException("HTTP Upgrade headers exceeded " + maxTotalBytes + " bytes");
    }

    static byte[] readNextPayload(
            InputStream in,
            Socket socket,
            long optionalDeadlineNanos,
            int maxPayloadBytes,
            FrameCallbacks callbacks)
            throws IOException {
        ByteArrayOutputStream fragmentedBuffer = null;
        int fragmentedOpcode = -1;

        while (true) {
            if (optionalDeadlineNanos > 0L) {
                applyRemainingDeadlineTimeout(socket, optionalDeadlineNanos);
            }
            RawWsFrame raw = readSingleRfc6455Frame(in, maxPayloadBytes);
            if (raw == null) {
                return null;
            }
            callbacks.onFrameActivity();
            switch (raw.opcode) {
                case WS_OP_PING -> callbacks.onPing(raw.payload);
                case WS_OP_PONG -> callbacks.onPong();
                case WS_OP_CLOSE -> {
                    callbacks.onClose(raw.payload);
                    return null;
                }
                case WS_OP_TEXT, WS_OP_BINARY -> {
                    if (fragmentedBuffer != null) {
                        throw new WireProtocolException(
                                WS_CLOSE_PROTOCOL_ERROR, "New data frame started before FIN");
                    }
                    if (raw.fin) {
                        return raw.payload;
                    }
                    fragmentedOpcode = raw.opcode;
                    fragmentedBuffer = new ByteArrayOutputStream(Math.max(256, raw.payload.length));
                    fragmentedBuffer.write(raw.payload);
                }
                case WS_OP_CONTINUATION -> {
                    if (fragmentedBuffer == null || fragmentedOpcode == -1) {
                        throw new WireProtocolException(
                                WS_CLOSE_PROTOCOL_ERROR, "Unexpected continuation frame");
                    }
                    if (fragmentedBuffer.size() + raw.payload.length > maxPayloadBytes) {
                        throw new WireProtocolException(
                                WS_CLOSE_MESSAGE_TOO_BIG, "Fragmented message exceeds 1 MiB cap");
                    }
                    fragmentedBuffer.write(raw.payload);
                    if (raw.fin) {
                        return fragmentedBuffer.toByteArray();
                    }
                }
                default -> throw new WireProtocolException(
                        WS_CLOSE_PROTOCOL_ERROR, "Unsupported WebSocket opcode: " + raw.opcode);
            }
        }
    }

    static RawWsFrame readSingleRfc6455Frame(InputStream in, int maxPayloadBytes) throws IOException {
        int b0 = in.read();
        if (b0 == -1) {
            return null;
        }
        int b1 = readRequiredByte(in);

        boolean fin = (b0 & 0x80) != 0;
        int rsv = (b0 & 0x70);
        if (rsv != 0) {
            throw new WireProtocolException(WS_CLOSE_PROTOCOL_ERROR, "Non-zero RSV bits rejected");
        }
        int opcode = (b0 & 0x0F);
        boolean masked = (b1 & 0x80) != 0;
        if (!masked) {
            throw new WireProtocolException(
                    WS_CLOSE_PROTOCOL_ERROR, "RFC 6455 client frames must be masked");
        }

        boolean isControl = (opcode & 0x08) != 0;
        int lenIndicator = (b1 & 0x7F);
        if (isControl && (!fin || lenIndicator > 125)) {
            throw new WireProtocolException(
                    WS_CLOSE_PROTOCOL_ERROR, "Invalid control frame fragmentation or size");
        }

        long payloadLength;
        if (lenIndicator <= 125) {
            payloadLength = lenIndicator;
        } else if (lenIndicator == 126) {
            int hi = readRequiredByte(in);
            int lo = readRequiredByte(in);
            payloadLength = ((hi << 8) | lo) & 0xFFFFL;
        } else {
            byte[] len8 = readExactBytes(in, 8);
            if ((len8[0] & 0x80) != 0) {
                throw new WireProtocolException(
                        WS_CLOSE_PROTOCOL_ERROR, "Negative 64-bit WebSocket payload length");
            }
            payloadLength = 0L;
            for (int i = 0; i < 8; i++) {
                payloadLength = (payloadLength << 8) | (len8[i] & 0xFFL);
            }
        }

        if (payloadLength > maxPayloadBytes) {
            throw new WireProtocolException(
                    WS_CLOSE_MESSAGE_TOO_BIG, "Frame payload exceeds 1 MiB limit: " + payloadLength);
        }

        byte[] maskKey = readExactBytes(in, 4);
        byte[] payload = readExactBytes(in, (int) payloadLength);
        for (int i = 0; i < payload.length; i++) {
            payload[i] ^= maskKey[i & 0x03];
        }
        return new RawWsFrame(fin, opcode, payload);
    }

    static int readRequiredByte(InputStream in) throws IOException {
        int b = in.read();
        if (b == -1) {
            throw new EOFException("Unexpected EOF inside WebSocket frame");
        }
        return b;
    }

    static byte[] readExactBytes(InputStream in, int len) throws IOException {
        if (len == 0) {
            return new byte[0];
        }
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n == -1) {
                throw new EOFException("Unexpected EOF reading WebSocket frame payload");
            }
            off += n;
        }
        return buf;
    }

    static int parseCloseCode(byte[] payload) {
        if (payload != null && payload.length >= 2) {
            return ((payload[0] & 0xFF) << 8) | (payload[1] & 0xFF);
        }
        return WS_CLOSE_NORMAL;
    }

    static byte[] buildClosePayload(int statusCode, String reason) {
        byte[] reasonBytes = (reason == null)
                ? new byte[0]
                : reason.getBytes(StandardCharsets.UTF_8);
        int cappedReasonLen = Math.min(reasonBytes.length, 123);
        byte[] payload = new byte[2 + cappedReasonLen];
        payload[0] = (byte) ((statusCode >>> 8) & 0xFF);
        payload[1] = (byte) (statusCode & 0xFF);
        if (cappedReasonLen > 0) {
            System.arraycopy(reasonBytes, 0, payload, 2, cappedReasonLen);
        }
        return payload;
    }

    /** Writes a single FIN=1 unmasked server-to-client RFC 6455 frame. Caller must hold writeMonitor. */
    static void writeRawServerFrame(OutputStream out, int opcode, byte[] payload) throws IOException {
        int len = payload.length;
        out.write(0x80 | (opcode & 0x0F)); // FIN=1, unmasked server-to-client frame
        if (len <= 125) {
            out.write(len);
        } else if (len <= 0xFFFF) {
            out.write(126);
            out.write((len >>> 8) & 0xFF);
            out.write(len & 0xFF);
        } else {
            out.write(127);
            long l = len;
            for (int shift = 56; shift >= 0; shift -= 8) {
                out.write((int) ((l >>> shift) & 0xFF));
            }
        }
        if (len > 0) {
            out.write(payload);
        }
        out.flush();
    }
}
