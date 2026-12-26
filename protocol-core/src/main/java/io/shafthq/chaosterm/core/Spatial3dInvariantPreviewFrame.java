package io.shafthq.chaosterm.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Compact mTLS 1.3 spatial 3D invariant and wireframe silhouette frame for Chaos Terminal.
 * - MAGIC = 0x43543344 ("CT3D"), PROTOCOL_VERSION = 1, MAX_FRAME_BYTES = 4096 (4 KiB).
 * - Renders <= 52-column unbroken portrait-phone ASCII silhouette + 4-color Caliber v2.0 status badges
 *   (WT, NM, taint, SPDX) with 0 SIGWINCH PTY resize events.
 * - API 29 zero-desugar safe; frozen baseline: versionName="4.3.5", versionCode=31.
 */
public final class Spatial3dInvariantPreviewFrame {

    public static final int MAGIC = 0x43543344;
    public static final byte PROTOCOL_VERSION = 1;
    public static final int MAX_FRAME_BYTES = 4096;
    public static final int MAX_EDGES = 160;
    public static final int MAX_SCENE_ID_UTF8_BYTES = 64;
    public static final int MAX_SPDX_ID_UTF8_BYTES = 32;
    public static final int MOBILE_MAX_COLS = 52;
    private static final int VALID_FLAGS_MASK = 0x03;

    public static final String FROZEN_VERSION_NAME = "4.3.5";
    public static final int FROZEN_VERSION_CODE = 31;

    private final String sceneId;
    private final boolean watertight;
    private final int nonManifoldEdges;
    private final boolean approximateTaint;
    private final String spdxId;
    private final short[] normalizedSegments; // [x0, y0, x1, y1] in [0..1000]

    public Spatial3dInvariantPreviewFrame(
            String sceneId,
            boolean watertight,
            int nonManifoldEdges,
            boolean approximateTaint,
            String spdxId,
            short[] normalizedSegments) {
        this.sceneId = sanitizeToken(sceneId, "sceneId", MAX_SCENE_ID_UTF8_BYTES);
        this.spdxId = sanitizeToken(spdxId, "spdxId", MAX_SPDX_ID_UTF8_BYTES);
        if (nonManifoldEdges < 0) {
            throw new IllegalArgumentException("nonManifoldEdges must be >= 0");
        }
        Objects.requireNonNull(normalizedSegments, "normalizedSegments");
        if (normalizedSegments.length % 4 != 0 || (normalizedSegments.length / 4) > MAX_EDGES) {
            throw new IllegalArgumentException("Invalid segment array length: " + normalizedSegments.length);
        }
        for (short v : normalizedSegments) {
            if (v < 0 || v > 1000) {
                throw new IllegalArgumentException("Normalized coordinate outside [0..1000]: " + v);
            }
        }
        this.watertight = watertight;
        this.nonManifoldEdges = nonManifoldEdges;
        this.approximateTaint = approximateTaint;
        this.normalizedSegments = normalizedSegments.clone();
    }

    private static String sanitizeToken(String raw, String field, int maxUtf8Bytes) {
        Objects.requireNonNull(raw, field);
        for (int i = 0; i < raw.length(); ) {
            int cp = raw.codePointAt(i);
            if (cp <= 0xFFFF && Character.isSurrogate((char) cp)) {
                throw new IllegalArgumentException("Lone surrogate forbidden in " + field);
            }
            int type = Character.getType(cp);
            if (Character.isISOControl(cp)
                    || type == Character.FORMAT
                    || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR) {
                throw new IllegalArgumentException("Control character forbidden in " + field);
            }
            i += Character.charCount(cp);
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty() || trimmed.getBytes(StandardCharsets.UTF_8).length > maxUtf8Bytes) {
            throw new IllegalArgumentException("Invalid " + field + " UTF-8 byte length");
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.contains("gltf") || lower.contains("<svg")) {
            throw new IllegalArgumentException("Raw mesh/SVG blob leak forbidden in " + field);
        }
        return trimmed;
    }

    public byte[] encodeWireFrame() {
        byte[] idBytes = sceneId.getBytes(StandardCharsets.UTF_8);
        byte[] spdxBytes = spdxId.getBytes(StandardCharsets.UTF_8);
        int segCount = normalizedSegments.length / 4;
        int total = 4 + 1 + 1 + 4 + 2 + idBytes.length + 2 + spdxBytes.length + 2 + (normalizedSegments.length * 2);
        if (total > MAX_FRAME_BYTES) {
            throw new IllegalStateException("CT3D frame exceeds 4096 B cap: " + total);
        }
        byte flags = (byte) ((watertight ? 0x01 : 0x00) | (approximateTaint ? 0x02 : 0x00));
        ByteBuffer buf = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN);
        buf.putInt(MAGIC);
        buf.put(PROTOCOL_VERSION);
        buf.put(flags);
        buf.putInt(nonManifoldEdges);
        buf.putShort((short) idBytes.length);
        buf.put(idBytes);
        buf.putShort((short) spdxBytes.length);
        buf.put(spdxBytes);
        buf.putShort((short) segCount);
        for (short s : normalizedSegments) {
            buf.putShort(s);
        }
        return buf.array();
    }

    public static Spatial3dInvariantPreviewFrame decodeWireFrame(byte[] wire) {
        Objects.requireNonNull(wire, "wire");
        if (wire.length < 16 || wire.length > MAX_FRAME_BYTES) {
            throw new IllegalArgumentException("CT3D frame size out of bounds: " + wire.length);
        }
        ByteBuffer buf = ByteBuffer.wrap(wire).order(ByteOrder.BIG_ENDIAN);
        if (buf.getInt() != MAGIC) {
            throw new IllegalArgumentException("Invalid CT3D magic");
        }
        byte ver = buf.get();
        if (ver != PROTOCOL_VERSION) {
            throw new IllegalArgumentException("Unsupported CT3D version: " + ver);
        }
        byte flags = buf.get();
        if ((flags & ~VALID_FLAGS_MASK) != 0) {
            throw new IllegalArgumentException("Unsupported CT3D flag bits: 0x" + Integer.toHexString(flags & 0xFF));
        }
        boolean wt = (flags & 0x01) != 0;
        boolean taint = (flags & 0x02) != 0;
        int nm = buf.getInt();
        int idLen = Short.toUnsignedInt(buf.getShort());
        if (idLen <= 0 || idLen > MAX_SCENE_ID_UTF8_BYTES || buf.remaining() < idLen + 4) {
            throw new IllegalArgumentException("Corrupt sceneId length");
        }
        byte[] idBytes = new byte[idLen];
        buf.get(idBytes);
        int spdxLen = Short.toUnsignedInt(buf.getShort());
        if (spdxLen <= 0 || spdxLen > MAX_SPDX_ID_UTF8_BYTES || buf.remaining() < spdxLen + 2) {
            throw new IllegalArgumentException("Corrupt spdxId length");
        }
        byte[] spdxBytes = new byte[spdxLen];
        buf.get(spdxBytes);
        int segCount = Short.toUnsignedInt(buf.getShort());
        if (segCount > MAX_EDGES || buf.remaining() != segCount * 8) {
            throw new IllegalArgumentException("Corrupt segment payload");
        }
        short[] segs = new short[segCount * 4];
        for (int i = 0; i < segs.length; i++) {
            segs[i] = buf.getShort();
        }
        return new Spatial3dInvariantPreviewFrame(
                decodeStrictUtf8(idBytes, "sceneId"),
                wt,
                nm,
                taint,
                decodeStrictUtf8(spdxBytes, "spdxId"),
                segs);
    }

    private static String decodeStrictUtf8(byte[] bytes, String field) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Invalid UTF-8 in " + field, ex);
        }
    }

    public String badgeStatusColorKey() {
        String up = spdxId.toUpperCase(Locale.ROOT);
        if (!watertight || nonManifoldEdges > 0 || up.contains("GPL") || up.contains("UNVERIFIED")) {
            return "ERROR_GARNET";
        }
        if (approximateTaint) {
            return "WARN_AMBER";
        }
        return "OK_EMERALD";
    }

    public List<String> renderPortraitHudLines(int cols, int canvasRows) {
        int safeCols = Math.max(28, Math.min(MOBILE_MAX_COLS, cols));
        int innerW = safeCols - 2;
        int safeRows = Math.max(6, Math.min(16, canvasRows));
        char[][] grid = new char[safeRows][innerW];
        for (int r = 0; r < safeRows; r++) {
            for (int c = 0; c < innerW; c++) {
                grid[r][c] = ' ';
            }
        }
        for (int i = 0; i + 3 < normalizedSegments.length; i += 4) {
            int x0 = (normalizedSegments[i] * (innerW - 1)) / 1000;
            int y0 = (normalizedSegments[i + 1] * (safeRows - 1)) / 1000;
            int x1 = (normalizedSegments[i + 2] * (innerW - 1)) / 1000;
            int y1 = (normalizedSegments[i + 3] * (safeRows - 1)) / 1000;
            drawBresenham(grid, x0, y0, x1, y1);
        }
        List<String> lines = new ArrayList<>(safeRows + 2);
        String header = "[" + sceneId + "] " + badgeStatusColorKey();
        lines.add(truncateCodePoints(header, safeCols));
        String badges = String.format(
                Locale.ROOT,
                "WT:%s NM:%d TAINT:%s SPDX:%s",
                watertight ? "ok" : "ERR",
                nonManifoldEdges,
                approximateTaint ? "approx" : "clean",
                spdxId);
        lines.add(truncateCodePoints(badges, safeCols));
        for (int r = 0; r < safeRows; r++) {
            lines.add("|" + new String(grid[r]) + "|");
        }
        return Collections.unmodifiableList(lines);
    }

    private static String truncateCodePoints(String s, int maxCodePoints) {
        if (s.codePointCount(0, s.length()) <= maxCodePoints) {
            return s;
        }
        int end = 0;
        int count = 0;
        while (end < s.length() && count < maxCodePoints) {
            end += Character.charCount(s.codePointAt(end));
            count++;
        }
        return s.substring(0, end);
    }

    private static void drawBresenham(char[][] grid, int x0, int y0, int x1, int y1) {
        int dx = Math.abs(x1 - x0);
        int sx = x0 < x1 ? 1 : -1;
        int dy = -Math.abs(y1 - y0);
        int sy = y0 < y1 ? 1 : -1;
        int err = dx + dy;
        int cx = x0;
        int cy = y0;
        while (true) {
            grid[cy][cx] = (cx == x0 && cy == y0) || (cx == x1 && cy == y1) ? '+' : '#';
            if (cx == x1 && cy == y1) {
                break;
            }
            int e2 = 2 * err;
            if (e2 >= dy) {
                err += dy;
                cx += sx;
            }
            if (e2 <= dx) {
                err += dx;
                cy += sy;
            }
        }
    }

    public String sceneId() {
        return sceneId;
    }

    public boolean watertight() {
        return watertight;
    }

    public int nonManifoldEdges() {
        return nonManifoldEdges;
    }

    public boolean approximateTaint() {
        return approximateTaint;
    }

    public String spdxId() {
        return spdxId;
    }
}
