package io.shafthq.chaosterm.core;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Dual-pin Single-QR mTLS 1.3 + SPKI pairing URI codec shared by the workstation generator,
 * Android intake, and iOS CaliberTerminalKit client. Fail-closed: rejects unknown schemes,
 * non-TLSv1.3 transports, malformed pins, fragments, userinfo, control chars, insecure relays,
 * and any secret/token query keys.
 */
public final class SingleQrPairingCodec {

    public static final String SCHEME = "chaosterm";
    public static final String HOST = "pair";
    public static final String PATH = "/v1";
    public static final String TLS_PROTOCOL = PinnedMtlsFactory.TLS_PROTOCOL;

    private static final int SPKI_HEX_LEN = 64;
    private static final int MAX_URI_CHARS = 2048;

    private SingleQrPairingCodec() {}

    public record Payload(
            String serverSpkiSha256Hex,
            String nextServerSpkiSha256Hex,
            String clientSpkiSha256Hex,
            String slots,
            String host,
            int port,
            String relay) {
        public Payload(
                String serverSpkiSha256Hex,
                String nextServerSpkiSha256Hex,
                String clientSpkiSha256Hex,
                String slots) {
            this(serverSpkiSha256Hex, nextServerSpkiSha256Hex, clientSpkiSha256Hex, slots, "", 0, "");
        }

        public Payload(
                String serverSpkiSha256Hex,
                String nextServerSpkiSha256Hex,
                String clientSpkiSha256Hex,
                String slots,
                String host,
                int port) {
            this(serverSpkiSha256Hex, nextServerSpkiSha256Hex, clientSpkiSha256Hex, slots, host, port, "");
        }
    }

    public static String encode(Payload payload) {
        Objects.requireNonNull(payload, "payload");
        String server = requireSpki("serverSpki", payload.serverSpkiSha256Hex());
        String next = optionalSpki("nextServerSpki", payload.nextServerSpkiSha256Hex());
        String client = optionalSpki("clientSpki", payload.clientSpkiSha256Hex());
        String slots = normalizeSlots(payload.slots());
        String host = optionalHost(payload.host());
        int port = optionalPort(payload.port());
        String relay = optionalRelay(payload.relay());
        StringBuilder sb = new StringBuilder(192);
        sb.append(SCHEME).append("://").append(HOST).append(PATH);
        sb.append("?tls=").append(TLS_PROTOCOL);
        sb.append("&serverSpki=").append(server);
        if (!next.isEmpty()) {
            sb.append("&nextServerSpki=").append(next);
        }
        if (!client.isEmpty()) {
            sb.append("&clientSpki=").append(client);
        }
        sb.append("&slots=").append(slots);
        if (!host.isEmpty()) {
            sb.append("&host=").append(urlEncode(host));
        }
        if (port > 0) {
            sb.append("&port=").append(port);
        }
        if (!relay.isEmpty()) {
            sb.append("&relay=").append(urlEncode(relay));
        }
        return sb.toString();
    }

    public static Payload decode(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("pairing URI must not be blank");
        }
        String trimmed = raw.trim();
        if (trimmed.length() > MAX_URI_CHARS) {
            throw new IllegalArgumentException("pairing URI exceeds max length");
        }
        if (hasControlChars(trimmed)) {
            throw new IllegalArgumentException("pairing URI must not contain control characters");
        }
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("pairing URI is malformed");
        }
        if (!SCHEME.equalsIgnoreCase(uri.getScheme())
                || !HOST.equalsIgnoreCase(uri.getHost())
                || !PATH.equals(uri.getPath())
                || uri.getRawUserInfo() != null
                || uri.getRawFragment() != null
                || uri.getPort() != -1) {
            throw new IllegalArgumentException("pairing URI must be chaosterm://pair/v1");
        }
        Map<String, String> query = parseQuery(uri.getRawQuery());
        rejectSecretKeys(query);
        String tls = query.getOrDefault("tls", "");
        if (!TLS_PROTOCOL.equals(tls)) {
            throw new IllegalArgumentException("pairing URI requires TLSv1.3");
        }
        String server = requireSpki("serverSpki", query.get("serverSpki"));
        String next = optionalSpki("nextServerSpki", query.get("nextServerSpki"));
        String client = optionalSpki("clientSpki", query.get("clientSpki"));
        String slots = normalizeSlots(query.get("slots"));
        String host = optionalHost(query.get("host"));
        int port = query.containsKey("port") ? requirePort(query.get("port")) : 0;
        String relay = optionalRelay(query.get("relay"));
        return new Payload(server, next, client, slots, host, port, relay);
    }

    public static boolean acceptsPinnedServerSpki(Payload payload, String currentlyPinnedSpkiHex) {
        if (payload == null || currentlyPinnedSpkiHex == null || currentlyPinnedSpkiHex.trim().isEmpty()) {
            return false;
        }
        String pinned = currentlyPinnedSpkiHex.trim().toLowerCase(Locale.ROOT);
        return pinned.equals(payload.serverSpkiSha256Hex())
                || (!payload.nextServerSpkiSha256Hex().isEmpty()
                        && pinned.equals(payload.nextServerSpkiSha256Hex()));
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> out = new LinkedHashMap<>();
        Set<String> seenLower = new HashSet<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return out;
        }
        for (String part : rawQuery.split("&")) {
            if (part.isEmpty()) {
                continue;
            }
            int eq = part.indexOf('=');
            String key = urlDecode(eq < 0 ? part : part.substring(0, eq));
            String value = eq < 0 ? "" : urlDecode(part.substring(eq + 1));
            if (hasControlChars(key) || hasControlChars(value)) {
                throw new IllegalArgumentException("pairing URI query must not contain control characters");
            }
            String lowerKey = key.toLowerCase(Locale.ROOT);
            if (!seenLower.add(lowerKey)) {
                throw new IllegalArgumentException("duplicate pairing URI query key");
            }
            out.put(key, value);
        }
        return out;
    }

    private static void rejectSecretKeys(Map<String, String> query) {
        for (String key : query.keySet()) {
            String lower = key.toLowerCase(Locale.ROOT);
            if (lower.contains("token")
                    || lower.contains("secret")
                    || lower.contains("password")
                    || lower.contains("passwd")
                    || lower.contains("private")) {
                throw new IllegalArgumentException("pairing URI must not carry secret query keys");
            }
        }
    }

    private static String requireSpki(String field, String raw) {
        String hex = optionalSpki(field, raw);
        if (hex.isEmpty()) {
            throw new IllegalArgumentException(field + " must be 64 hex chars");
        }
        return hex;
    }

    private static String optionalSpki(String field, String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "";
        }
        String hex = raw.trim().toLowerCase(Locale.ROOT);
        if (hex.length() != SPKI_HEX_LEN) {
            throw new IllegalArgumentException(field + " must be 64 hex chars");
        }
        for (int i = 0; i < hex.length(); i++) {
            char c = hex.charAt(i);
            boolean hexChar = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hexChar) {
                throw new IllegalArgumentException(field + " must be 64 hex chars");
            }
        }
        return hex;
    }

    private static String optionalHost(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "";
        }
        String host = raw.trim();
        if (host.length() > 253 || hasControlChars(host)) {
            throw new IllegalArgumentException("pairing URI host is malformed");
        }
        if (isWildcardHost(host)) {
            throw new IllegalArgumentException("pairing URI host must be a reachable address");
        }
        if (host.startsWith("[") || host.endsWith("]")) {
            if (!host.startsWith("[") || !host.endsWith("]") || host.length() < 4) {
                throw new IllegalArgumentException("pairing URI IPv6 host is malformed");
            }
            String inner = host.substring(1, host.length() - 1);
            if (inner.indexOf(':') < 0) {
                throw new IllegalArgumentException("pairing URI IPv6 host is malformed");
            }
            for (int i = 0; i < inner.length(); i++) {
                char c = inner.charAt(i);
                boolean ok = (c >= '0' && c <= '9')
                        || (c >= 'a' && c <= 'f')
                        || (c >= 'A' && c <= 'F')
                        || c == ':'
                        || c == '.';
                if (!ok) {
                    throw new IllegalArgumentException("pairing URI IPv6 host is malformed");
                }
            }
            return host;
        }
        if (host.startsWith("-")
                || host.endsWith("-")
                || host.startsWith(".")
                || host.endsWith(".")
                || host.contains("..")) {
            throw new IllegalArgumentException("pairing URI host is malformed");
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean ok = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || c == '.'
                    || c == '-';
            if (!ok) {
                throw new IllegalArgumentException("pairing URI host is malformed");
            }
        }
        return host;
    }

    private static String optionalRelay(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "";
        }
        String relay = raw.trim();
        if (hasControlChars(relay)) {
            throw new IllegalArgumentException("pairing URI relay contains control characters");
        }
        for (int i = 0; i < relay.length(); i++) {
            if (Character.isWhitespace(relay.charAt(i))) {
                throw new IllegalArgumentException("pairing URI relay must not contain whitespace");
            }
        }
        URI relayUri;
        try {
            relayUri = URI.create(relay);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("pairing URI relay is malformed");
        }
        if (!"wss".equalsIgnoreCase(relayUri.getScheme())
                || relayUri.getRawUserInfo() != null
                || relayUri.getRawFragment() != null
                || relayUri.getHost() == null
                || relayUri.getHost().isEmpty()) {
            throw new IllegalArgumentException("pairing URI relay must be wss:// without userinfo or fragment");
        }
        optionalHost(relayUri.getHost());
        int relayPort = relayUri.getPort();
        if (relayPort != -1 && (relayPort < 1 || relayPort > 65535)) {
            throw new IllegalArgumentException("pairing URI relay port must be in 1..65535");
        }
        return relay;
    }

    private static boolean hasControlChars(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x1F || (c >= 0x7F && c <= 0x9F) || c == 0x2028 || c == 0x2029) {
                return true;
            }
        }
        return false;
    }

    public static boolean isWildcardHost(String host) {
        if (host == null || host.trim().isEmpty()) {
            return false;
        }
        String normalized = normalizeHost(host);
        if (normalized.equals("0.0.0.0")
                || normalized.equals("::")
                || normalized.equals("::0")
                || normalized.equals("0:0:0:0:0:0:0:0")
                || normalized.equals("*")) {
            return true;
        }
        InetAddress address = literalAddress(normalized);
        return address != null && address.isAnyLocalAddress();
    }

    public static boolean isLoopbackHost(String host) {
        if (host == null || host.trim().isEmpty()) {
            return false;
        }
        String normalized = normalizeHost(host);
        if (normalized.equals("localhost")
                || normalized.equals("::1")
                || normalized.startsWith("127.")) {
            return true;
        }
        InetAddress address = literalAddress(normalized);
        return address != null && address.isLoopbackAddress();
    }

    public static String normalizeHost(String host) {
        String normalized = host.trim().toLowerCase(Locale.ROOT);
        if (normalized.startsWith("[") && normalized.endsWith("]") && normalized.length() > 2) {
            normalized = normalized.substring(1, normalized.length() - 1);
        }
        while (normalized.endsWith(".") && normalized.length() > 1) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        int zone = normalized.indexOf('%');
        if (zone > 0) {
            normalized = normalized.substring(0, zone);
        }
        return normalized;
    }

    private static InetAddress literalAddress(String normalized) {
        boolean ipv4 = true;
        boolean sawDigit = false;
        for (int i = 0; i < normalized.length(); i++) {
            char c = normalized.charAt(i);
            if (c >= '0' && c <= '9') {
                sawDigit = true;
            } else if (c != '.') {
                ipv4 = false;
                break;
            }
        }
        boolean ipv6 = normalized.indexOf(':') >= 0;
        if (!(ipv4 && sawDigit) && !ipv6) {
            return null;
        }
        try {
            return InetAddress.getByName(normalized);
        } catch (UnknownHostException ex) {
            return null;
        }
    }

    private static int requirePort(String raw) {
        if (raw == null || raw.isEmpty()) {
            throw new IllegalArgumentException("pairing URI port is malformed");
        }
        char first = raw.charAt(0);
        if (first < '1' || first > '9') {
            throw new IllegalArgumentException("pairing URI port must be canonical positive integer in 1..65535");
        }
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException("pairing URI port is malformed");
            }
        }
        try {
            int port = Integer.parseInt(raw);
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("pairing URI port must be in 1..65535");
            }
            return port;
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("pairing URI port is malformed");
        }
    }

    private static int optionalPort(int port) {
        if (port == 0) {
            return 0;
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("pairing URI port must be in 1..65535");
        }
        return port;
    }

    private static String normalizeSlots(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "chaosterm";
        }
        String slots = raw.trim().toLowerCase(Locale.ROOT);
        if (!slots.matches("chaosterm(,chaoscontrol)?")) {
            throw new IllegalArgumentException("slots must be chaosterm or chaosterm,chaoscontrol");
        }
        return slots;
    }

    private static String urlDecode(String raw) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '%') {
                if (i + 2 >= raw.length()) {
                    throw new IllegalArgumentException("pairing URI query has truncated percent escape");
                }
                int hi = hexNibble(raw.charAt(i + 1));
                int lo = hexNibble(raw.charAt(i + 2));
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException("pairing URI query has invalid percent escape");
                }
                out.write((hi << 4) | lo);
                i += 2;
            } else if (c < 0x80) {
                out.write((byte) c);
            } else {
                byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                out.write(utf8, 0, utf8.length);
            }
        }
        try {
            return StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(out.toByteArray()))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("pairing URI query is not valid UTF-8");
        }
    }

    private static int hexNibble(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return 10 + (c - 'a');
        }
        if (c >= 'A' && c <= 'F') {
            return 10 + (c - 'A');
        }
        return -1;
    }

    private static String urlEncode(String raw) {
        byte[] bytes = raw.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(bytes.length + 16);
        final char[] hex = "0123456789ABCDEF".toCharArray();
        for (byte b : bytes) {
            int v = b & 0xFF;
            boolean unreserved = (v >= 'A' && v <= 'Z')
                    || (v >= 'a' && v <= 'z')
                    || (v >= '0' && v <= '9')
                    || v == '-'
                    || v == '.'
                    || v == '_'
                    || v == '~';
            if (unreserved) {
                sb.append((char) v);
            } else {
                sb.append('%').append(hex[(v >>> 4) & 0x0F]).append(hex[v & 0x0F]);
            }
        }
        return sb.toString();
    }
}
