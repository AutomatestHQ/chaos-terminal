package io.shafthq.chaosterm.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Bounded 4 KiB CTKG binary telemetry frame codec for Chaos Terminal mTLS 1.3 mobile companion HUD.
 * Enforces zero child PII fields (opaque slug only) and SIGWINCH-free 2-row compact formatting.
 */
public final class KidGamePlaytestHudFrame {

    public static final int MAGIC = 0x43544B47; // "CTKG"
    public static final byte VERSION = 1;
    public static final int MAX_FRAME_BYTES = 4096;
    public static final int FLAG_LEVEL_SOLVABLE = 1;
    public static final int FLAG_PSE_PASS = 1 << 1;

    private static final int HEADER_BYTES = 4 + 1 + 2; // magic + version + payload length
    private static final int MAX_SLUG_BYTES = 48;
    private static final Pattern SAFE_SESSION_SLUG = Pattern.compile("^[a-z0-9][a-z0-9_-]{0,47}$");

    private final String sessionSlug;
    private final int ageBandMin;
    private final int ageBandMax;
    private final int masteryCount;
    private final int flags;
    private final int activeFps;
    private final int particleCount;
    private final int voxelChunkCount;
    private final int remainingSessionSeconds;

    public KidGamePlaytestHudFrame(
            String sessionSlug,
            int ageBandMin,
            int ageBandMax,
            int masteryCount,
            boolean levelSolvable,
            boolean psePass,
            int activeFps,
            int particleCount,
            int voxelChunkCount,
            int remainingSessionSeconds
    ) {
        Objects.requireNonNull(sessionSlug, "sessionSlug");
        if (!SAFE_SESSION_SLUG.matcher(sessionSlug).matches()) {
            throw new IllegalArgumentException("sessionSlug must be an opaque lowercase PII-free slug");
        }
        if (ageBandMin < 3 || ageBandMax > 17 || ageBandMin > ageBandMax) {
            throw new IllegalArgumentException("Invalid age band: " + ageBandMin + "-" + ageBandMax);
        }
        if (masteryCount < 0 || masteryCount > 10_000) {
            throw new IllegalArgumentException("masteryCount out of bounds");
        }
        if (activeFps < 0 || activeFps > 240) {
            throw new IllegalArgumentException("activeFps out of bounds");
        }
        if (particleCount < 0 || particleCount > 1_000_000) {
            throw new IllegalArgumentException("particleCount out of bounds");
        }
        if (voxelChunkCount < 0 || voxelChunkCount > 100_000) {
            throw new IllegalArgumentException("voxelChunkCount out of bounds");
        }
        if (remainingSessionSeconds < 0 || remainingSessionSeconds > 7200) {
            throw new IllegalArgumentException("remainingSessionSeconds out of bounds");
        }
        this.sessionSlug = sessionSlug;
        this.ageBandMin = ageBandMin;
        this.ageBandMax = ageBandMax;
        this.masteryCount = masteryCount;
        int f = 0;
        if (levelSolvable) f |= FLAG_LEVEL_SOLVABLE;
        if (psePass) f |= FLAG_PSE_PASS;
        this.flags = f;
        this.activeFps = activeFps;
        this.particleCount = particleCount;
        this.voxelChunkCount = voxelChunkCount;
        this.remainingSessionSeconds = remainingSessionSeconds;
    }

    public String sessionSlug() { return sessionSlug; }
    public int ageBandMin() { return ageBandMin; }
    public int ageBandMax() { return ageBandMax; }
    public int masteryCount() { return masteryCount; }
    public boolean levelSolvable() { return (flags & FLAG_LEVEL_SOLVABLE) != 0; }
    public boolean psePass() { return (flags & FLAG_PSE_PASS) != 0; }
    public int activeFps() { return activeFps; }
    public int particleCount() { return particleCount; }
    public int voxelChunkCount() { return voxelChunkCount; }
    public int remainingSessionSeconds() { return remainingSessionSeconds; }

    public byte[] encode() {
        byte[] slugBytes = sessionSlug.getBytes(StandardCharsets.UTF_8);
        if (slugBytes.length > MAX_SLUG_BYTES) {
            throw new IllegalArgumentException("sessionSlug exceeds " + MAX_SLUG_BYTES + " bytes");
        }
        int payloadLen = 1 + slugBytes.length + 1 + 1 + 2 + 1 + 2 + 4 + 4 + 2;
        int totalLen = HEADER_BYTES + payloadLen;
        if (totalLen > MAX_FRAME_BYTES) {
            throw new IllegalArgumentException("Encoded CTKG frame exceeds " + MAX_FRAME_BYTES + " bytes");
        }
        ByteBuffer buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN);
        buf.putInt(MAGIC);
        buf.put(VERSION);
        buf.putShort((short) payloadLen);
        buf.put((byte) slugBytes.length);
        buf.put(slugBytes);
        buf.put((byte) ageBandMin);
        buf.put((byte) ageBandMax);
        buf.putShort((short) masteryCount);
        buf.put((byte) flags);
        buf.putShort((short) activeFps);
        buf.putInt(particleCount);
        buf.putInt(voxelChunkCount);
        buf.putShort((short) remainingSessionSeconds);
        return buf.array();
    }

    public static KidGamePlaytestHudFrame decode(byte[] raw) {
        Objects.requireNonNull(raw, "raw");
        if (raw.length > MAX_FRAME_BYTES) {
            throw new IllegalArgumentException("CTKG frame exceeds max cap of " + MAX_FRAME_BYTES + " bytes");
        }
        if (raw.length < HEADER_BYTES + 18) {
            throw new IllegalArgumentException("CTKG frame truncated");
        }
        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);
        int magic = buf.getInt();
        if (magic != MAGIC) {
            throw new IllegalArgumentException("Invalid CTKG magic header");
        }
        byte version = buf.get();
        if (version != VERSION) {
            throw new IllegalArgumentException("Unsupported CTKG frame version: " + version);
        }
        int payloadLen = Short.toUnsignedInt(buf.getShort());
        if (payloadLen != raw.length - HEADER_BYTES) {
            throw new IllegalArgumentException("CTKG payload length mismatch");
        }
        int slugLen = Byte.toUnsignedInt(buf.get());
        if (slugLen == 0 || slugLen > MAX_SLUG_BYTES || buf.remaining() < slugLen + 17) {
            throw new IllegalArgumentException("Invalid CTKG slug length");
        }
        byte[] slugBytes = new byte[slugLen];
        buf.get(slugBytes);
        String slug = new String(slugBytes, StandardCharsets.UTF_8);
        int ageMin = Byte.toUnsignedInt(buf.get());
        int ageMax = Byte.toUnsignedInt(buf.get());
        int mastery = Short.toUnsignedInt(buf.getShort());
        int flags = Byte.toUnsignedInt(buf.get()); // unknown upper bits masked off for forward compat
        int fps = Short.toUnsignedInt(buf.getShort());
        int particles = buf.getInt();
        int chunks = buf.getInt();
        int remaining = Short.toUnsignedInt(buf.getShort());
        if (buf.hasRemaining()) {
            throw new IllegalArgumentException("Trailing bytes in CTKG frame");
        }
        return new KidGamePlaytestHudFrame(
                slug, ageMin, ageMax, mastery,
                (flags & FLAG_LEVEL_SOLVABLE) != 0,
                (flags & FLAG_PSE_PASS) != 0,
                fps, particles, chunks, remaining
        );
    }

    /**
     * Renders a SIGWINCH-free 2-row fixed-height mobile HUD summary string.
     */
    public String formatTwoRowHud() {
        String row1 = String.format(java.util.Locale.ROOT,
                "CTKG %s [%d-%dy] M:%d SOL:%s PSE:%s",
                sessionSlug, ageBandMin, ageBandMax, masteryCount,
                levelSolvable() ? "OK" : "FAIL",
                psePass() ? "OK" : "FAIL");
        String row2 = String.format(java.util.Locale.ROOT,
                "FPS:%d PT:%d CK:%d LEFT:%02d:%02d",
                activeFps, particleCount, voxelChunkCount,
                remainingSessionSeconds / 60, remainingSessionSeconds % 60);
        return row1 + "\n" + row2;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof KidGamePlaytestHudFrame other)) return false;
        return ageBandMin == other.ageBandMin
                && ageBandMax == other.ageBandMax
                && masteryCount == other.masteryCount
                && flags == other.flags
                && activeFps == other.activeFps
                && particleCount == other.particleCount
                && voxelChunkCount == other.voxelChunkCount
                && remainingSessionSeconds == other.remainingSessionSeconds
                && sessionSlug.equals(other.sessionSlug);
    }

    @Override
    public int hashCode() {
        return Objects.hash(sessionSlug, ageBandMin, ageBandMax, masteryCount, flags,
                activeFps, particleCount, voxelChunkCount, remainingSessionSeconds);
    }
}
