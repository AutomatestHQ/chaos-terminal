package io.shafthq.chaosterm.server.fleet;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Compact binary mTLS 1.3 control frame (MAGIC 0x4354464D = "CTFM", <= 4096 B << 48 KiB)
 * synchronizing N-device Chaos Control Fleet Mesh peer state and ADR-006 1-tap PTY handoff
 * badges into the Chaos Terminal Sessions & Fleet Drawer with 0 SIGWINCH thrashing and
 * zero Sapphire in Caliber v2.0 surfaces.
 */
public final class FleetMeshPeerHandoffFrame {

    public static final int MAGIC = 0x4354464D;
    public static final byte VERSION = 1;
    public static final int MAX_WIRE_BYTES = 4096;
    public static final String FROZEN_VERSION_NAME = "4.3.5";
    public static final int FROZEN_VERSION_CODE = 31;

    private static final int MIN_WIRE_BYTES = 106;
    private static final int MAX_DEVICE_ID_BYTES = 64;
    private static final int MAX_NICKNAME_BYTES = 32;
    private static final int MAX_SPKI_BYTES = 64;

    private static final Pattern DEVICE_ID_RE = Pattern.compile("^dev-[a-z0-9]{1,47}-[0-9a-f]{12}$");
    private static final Pattern NICKNAME_RE = Pattern.compile("^[a-z0-9][a-z0-9_-]{1,31}$");
    private static final Pattern HANDSET_MODEL_CODE_RE = Pattern.compile("^[a-z]\\d{2}(?:ultra|plus|fe|edge)?$");
    private static final Pattern HEX64_RE = Pattern.compile("^[0-9a-f]{64}$");

    public enum LinkTransport {
        LAN_MTLS_DIRECT(1, "#38BDF8"),
        E2EE_BLIND_RELAY(2, "#22C55E"),
        IDLE_LINK_REST(3, "#94A3B8"),
        OFFLINE_DOCTOR(4, "#C4162A");

        private final int code;
        private final String caliberHex;

        LinkTransport(int code, String caliberHex) {
            this.code = code;
            this.caliberHex = caliberHex;
        }

        public int code() {
            return code;
        }

        public String caliberHex() {
            return caliberHex;
        }

        public boolean isActiveBright() {
            return this == LAN_MTLS_DIRECT || this == E2EE_BLIND_RELAY;
        }

        public static LinkTransport fromCode(int code) {
            for (LinkTransport t : values()) {
                if (t.code == code) {
                    return t;
                }
            }
            throw new IllegalArgumentException("Unknown LinkTransport code: " + code);
        }
    }

    private final String deviceId;
    private final String nickname;
    private final String leafSpkiSha256;
    private final LinkTransport transport;
    private final int streamFps;
    private final long generationEpoch;

    public FleetMeshPeerHandoffFrame(
            String deviceId,
            String nickname,
            String leafSpkiSha256,
            LinkTransport transport,
            int streamFps,
            long generationEpoch) {
        this.deviceId = Objects.requireNonNull(deviceId, "deviceId");
        this.nickname = Objects.requireNonNull(nickname, "nickname");
        this.leafSpkiSha256 = Objects.requireNonNull(leafSpkiSha256, "leafSpkiSha256").toLowerCase(Locale.ROOT);
        this.transport = Objects.requireNonNull(transport, "transport");
        this.streamFps = streamFps;
        this.generationEpoch = generationEpoch;

        if (!DEVICE_ID_RE.matcher(this.deviceId).matches()) {
            throw new IllegalArgumentException("Malformed fleet deviceId");
        }
        if (HANDSET_MODEL_CODE_RE.matcher(this.nickname).matches()
                || !NICKNAME_RE.matcher(this.nickname).matches()) {
            throw new IllegalArgumentException("Forbidden or invalid fleet nickname");
        }
        if (!HEX64_RE.matcher(this.leafSpkiSha256).matches()) {
            throw new IllegalArgumentException("Invalid 64-hex leaf SPKI digest");
        }
        if (!this.deviceId.endsWith("-" + this.leafSpkiSha256.substring(0, 12))) {
            throw new IllegalArgumentException("deviceId suffix must match leaf SPKI prefix");
        }
        if (streamFps < 0 || streamFps > 120) {
            throw new IllegalArgumentException("streamFps out of [0, 120] bounds");
        }
        if (generationEpoch <= 0L) {
            throw new IllegalArgumentException("generationEpoch must be positive");
        }
    }

    public String deviceId() {
        return deviceId;
    }

    public String nickname() {
        return nickname;
    }

    public String leafSpkiSha256() {
        return leafSpkiSha256;
    }

    public LinkTransport transport() {
        return transport;
    }

    public int streamFps() {
        return streamFps;
    }

    public long generationEpoch() {
        return generationEpoch;
    }

    public byte[] encode() {
        byte[] idBytes = deviceId.getBytes(StandardCharsets.US_ASCII);
        byte[] nickBytes = nickname.getBytes(StandardCharsets.US_ASCII);
        byte[] spkiBytes = leafSpkiSha256.getBytes(StandardCharsets.US_ASCII);
        int total = 4 + 1 + 1 + 2 + 8 + 2 + idBytes.length + 2 + nickBytes.length + 2 + spkiBytes.length;
        if (total > MAX_WIRE_BYTES) {
            throw new IllegalStateException("CTFM frame exceeds 4096 B cap: " + total);
        }
        ByteBuffer buf = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN);
        buf.putInt(MAGIC);
        buf.put(VERSION);
        buf.put((byte) transport.code());
        buf.putShort((short) streamFps);
        buf.putLong(generationEpoch);
        buf.putShort((short) idBytes.length);
        buf.put(idBytes);
        buf.putShort((short) nickBytes.length);
        buf.put(nickBytes);
        buf.putShort((short) spkiBytes.length);
        buf.put(spkiBytes);
        return buf.array();
    }

    public static FleetMeshPeerHandoffFrame decode(byte[] wire) {
        if (wire == null || wire.length < MIN_WIRE_BYTES || wire.length > MAX_WIRE_BYTES) {
            throw new IllegalArgumentException("Invalid CTFM wire length");
        }
        ByteBuffer buf = ByteBuffer.wrap(wire).order(ByteOrder.BIG_ENDIAN);
        if (buf.getInt() != MAGIC) {
            throw new IllegalArgumentException("Invalid CTFM magic");
        }
        if (buf.get() != VERSION) {
            throw new IllegalArgumentException("Unsupported CTFM version");
        }
        LinkTransport tr = LinkTransport.fromCode(Byte.toUnsignedInt(buf.get()));
        int fps = Short.toUnsignedInt(buf.getShort());
        long epoch = buf.getLong();
        String id = readBoundedAscii(buf, MAX_DEVICE_ID_BYTES);
        String nick = readBoundedAscii(buf, MAX_NICKNAME_BYTES);
        String spki = readBoundedAscii(buf, MAX_SPKI_BYTES);
        if (buf.hasRemaining()) {
            throw new IllegalArgumentException("Trailing bytes in CTFM frame");
        }
        if (!HEX64_RE.matcher(spki).matches()) {
            throw new IllegalArgumentException("Non-canonical leaf SPKI digest on wire");
        }
        return new FleetMeshPeerHandoffFrame(id, nick, spki, tr, fps, epoch);
    }

    private static String readBoundedAscii(ByteBuffer buf, int maxLen) {
        if (buf.remaining() < 2) {
            throw new IllegalArgumentException("Truncated field length");
        }
        int len = Short.toUnsignedInt(buf.getShort());
        if (len == 0 || len > maxLen || buf.remaining() < len) {
            throw new IllegalArgumentException("Invalid bounded string length");
        }
        byte[] raw = new byte[len];
        buf.get(raw);
        for (byte b : raw) {
            if (b < 0x21 || b > 0x7E) {
                throw new IllegalArgumentException("Non-printable ASCII byte in CTFM field");
            }
        }
        return new String(raw, StandardCharsets.US_ASCII);
    }
}
