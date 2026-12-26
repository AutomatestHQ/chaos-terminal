package io.shafthq.chaosterm.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Compact pure-JDK 17 wire frame carrying restart-persistent batch dubbing
 * job summaries over pinned mTLS 1.3 without raw transcript text (Zero-PII).
 * Enforces {@link #MAX_WIRE_BYTES} well below the 48 KiB transport ceiling
 * and maps states to 4-color zero-SIGWINCH mobile session-drawer badges.
 */
public final class DubBatchAttentionSummaryFrame {

    public static final int MAGIC = 0x43544442; // "CTDB"
    public static final byte SCHEMA_VERSION = 1;
    public static final int MAX_WIRE_BYTES = 4096;
    public static final int TRANSPORT_CEILING_BYTES = 49_152;
    public static final int MAX_INDEX_LIST_SIZE = 256;
    public static final int MAX_ID_UTF8_BYTES = 128;

    public enum Status {
        READY_CLEAN(0),
        NEEDS_ATTENTION(1),
        INTERRUPTED_RESUMABLE(2),
        PARKED_VRAM_FREED(3),
        ENGINE_TERMINATED(4);

        public final int code;

        Status(int code) {
            this.code = code;
        }

        public static Status fromCode(int code) {
            for (Status s : values()) {
                if (s.code == code) {
                    return s;
                }
            }
            throw new IllegalArgumentException("Unknown Status code: " + code);
        }
    }

    public enum TerminationReason {
        NONE(0),
        ENGINE_OOM(1),
        ENGINE_CRASH(2),
        PRE_LOAD_DEADLINE_ABORTED_4987(3),
        OFFLINE_CACHE_READY_5008(4);

        public final int code;

        TerminationReason(int code) {
            this.code = code;
        }

        public static TerminationReason fromCode(int code) {
            for (TerminationReason r : values()) {
                if (r.code == code) {
                    return r;
                }
            }
            throw new IllegalArgumentException("Unknown TerminationReason code: " + code);
        }
    }

    public enum DrawerBadge {
        ACTIVE_BRIGHT_GREEN,
        ATTENTION_AMBER,
        INACTIVE_DIM_PARKED,
        ALERT_RED
    }

    public record Summary(
            String jobId,
            String engineId,
            Status status,
            TerminationReason terminationReason,
            int totalLines,
            List<Integer> untranslatedLines,
            List<Integer> overrunCutOffLines,
            List<Integer> unspokenLines,
            long updatedEpochMs) {
        public Summary {
            jobId = sanitizeSafeId(jobId, "jobId");
            engineId = sanitizeSafeId(engineId, "engineId");
            status = Objects.requireNonNull(status, "status");
            terminationReason = Objects.requireNonNull(terminationReason, "terminationReason");
            if (totalLines < 0) {
                throw new IllegalArgumentException("totalLines must be >= 0");
            }
            if (updatedEpochMs < 0L) {
                throw new IllegalArgumentException("updatedEpochMs must be >= 0");
            }
            untranslatedLines = copyBoundedIndices(untranslatedLines, "untranslatedLines");
            overrunCutOffLines = copyBoundedIndices(overrunCutOffLines, "overrunCutOffLines");
            unspokenLines = copyBoundedIndices(unspokenLines, "unspokenLines");
        }

        public DrawerBadge drawerBadge() {
            return mapDrawerBadge(status, terminationReason);
        }
    }

    private DubBatchAttentionSummaryFrame() {
    }

    public static DrawerBadge mapDrawerBadge(Status status, TerminationReason reason) {
        Objects.requireNonNull(status, "status");
        Objects.requireNonNull(reason, "reason");
        if (status == Status.ENGINE_TERMINATED
                || reason == TerminationReason.ENGINE_OOM
                || reason == TerminationReason.ENGINE_CRASH
                || reason == TerminationReason.PRE_LOAD_DEADLINE_ABORTED_4987) {
            return DrawerBadge.ALERT_RED;
        }
        if (status == Status.PARKED_VRAM_FREED) {
            return DrawerBadge.INACTIVE_DIM_PARKED;
        }
        if (status == Status.NEEDS_ATTENTION || status == Status.INTERRUPTED_RESUMABLE) {
            return DrawerBadge.ATTENTION_AMBER;
        }
        return DrawerBadge.ACTIVE_BRIGHT_GREEN;
    }

    /**
     * Zero-PII scrub: rejects raw transcript fields when constructing telemetry
     * or log strings; only numeric counts and safe IDs are emitted.
     */
    public static String formatZeroPiiTelemetryLine(Summary summary, String untrustedRawTranscript) {
        Objects.requireNonNull(summary, "summary");
        int droppedTranscriptChars = untrustedRawTranscript == null ? 0 : untrustedRawTranscript.length();
        return "job=" + summary.jobId()
                + " engine=" + summary.engineId()
                + " status=" + summary.status().name()
                + " badge=" + summary.drawerBadge().name()
                + " reason=" + summary.terminationReason().name()
                + " total=" + summary.totalLines()
                + " untranslated=" + summary.untranslatedLines().size()
                + " overrun=" + summary.overrunCutOffLines().size()
                + " unspoken=" + summary.unspokenLines().size()
                + " scrubbedTranscriptChars=" + droppedTranscriptChars;
    }

    public static byte[] encode(Summary summary) {
        Objects.requireNonNull(summary, "summary");
        ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeInt(MAGIC);
            out.writeByte(SCHEMA_VERSION);
            writeUtfBounded(out, summary.jobId());
            writeUtfBounded(out, summary.engineId());
            out.writeByte(summary.status().code);
            out.writeByte(summary.terminationReason().code);
            out.writeInt(summary.totalLines());
            writeIndexList(out, summary.untranslatedLines());
            writeIndexList(out, summary.overrunCutOffLines());
            writeIndexList(out, summary.unspokenLines());
            out.writeLong(summary.updatedEpochMs());
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to encode DubBatchAttentionSummaryFrame", ex);
        }
        byte[] bytes = baos.toByteArray();
        if (bytes.length > MAX_WIRE_BYTES) {
            throw new IllegalArgumentException(
                    "Encoded frame exceeds MAX_WIRE_BYTES (" + bytes.length + " > " + MAX_WIRE_BYTES + ")");
        }
        return bytes;
    }

    public static Summary decode(byte[] wireBytes) {
        if (wireBytes == null || wireBytes.length == 0) {
            throw new IllegalArgumentException("wireBytes must not be empty");
        }
        if (wireBytes.length > MAX_WIRE_BYTES) {
            throw new IllegalArgumentException(
                    "wireBytes exceeds MAX_WIRE_BYTES (" + wireBytes.length + " > " + MAX_WIRE_BYTES + ")");
        }
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(wireBytes))) {
            int magic = in.readInt();
            if (magic != MAGIC) {
                throw new IllegalArgumentException("Bad magic header: 0x" + Integer.toHexString(magic));
            }
            byte version = in.readByte();
            if (version != SCHEMA_VERSION) {
                throw new IllegalArgumentException("Unsupported schema version: " + version);
            }
            String jobId = readUtfBounded(in);
            String engineId = readUtfBounded(in);
            Status status = Status.fromCode(in.readUnsignedByte());
            TerminationReason reason = TerminationReason.fromCode(in.readUnsignedByte());
            int totalLines = in.readInt();
            List<Integer> untranslated = readIndexList(in);
            List<Integer> overrun = readIndexList(in);
            List<Integer> unspoken = readIndexList(in);
            long updatedEpochMs = in.readLong();
            if (in.read() != -1) {
                throw new IllegalArgumentException("Trailing bytes detected");
            }
            return new Summary(jobId, engineId, status, reason, totalLines, untranslated, overrun, unspoken, updatedEpochMs);
        } catch (IOException ex) {
            throw new IllegalArgumentException("Malformed DubBatchAttentionSummaryFrame", ex);
        }
    }

    private static String sanitizeSafeId(String raw, String field) {
        if (raw == null || raw.isEmpty()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        byte[] utf8 = raw.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_ID_UTF8_BYTES) {
            throw new IllegalArgumentException(field + " exceeds " + MAX_ID_UTF8_BYTES + " UTF-8 bytes");
        }
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.' || c == ':';
            if (!ok) {
                throw new IllegalArgumentException(field + " contains forbidden character (zero-PII safe IDs only)");
            }
        }
        return raw;
    }

    private static List<Integer> copyBoundedIndices(List<Integer> src, String field) {
        if (src == null || src.isEmpty()) {
            return Collections.emptyList();
        }
        if (src.size() > MAX_INDEX_LIST_SIZE) {
            throw new IllegalArgumentException(field + " exceeds MAX_INDEX_LIST_SIZE=" + MAX_INDEX_LIST_SIZE);
        }
        List<Integer> copy = new ArrayList<>(src.size());
        for (Integer idx : src) {
            if (idx == null || idx < 0) {
                throw new IllegalArgumentException(field + " contains negative or null index");
            }
            copy.add(idx);
        }
        return Collections.unmodifiableList(copy);
    }

    private static void writeUtfBounded(DataOutputStream out, String s) throws IOException {
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        out.writeShort(bytes.length);
        out.write(bytes);
    }

    private static String readUtfBounded(DataInputStream in) throws IOException {
        int len = in.readUnsignedShort();
        if (len <= 0 || len > MAX_ID_UTF8_BYTES) {
            throw new IllegalArgumentException("Invalid bounded UTF length: " + len);
        }
        byte[] bytes = new byte[len];
        in.readFully(bytes);
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Invalid UTF-8 bytes in identifier field", ex);
        }
    }

    private static void writeIndexList(DataOutputStream out, List<Integer> indices) throws IOException {
        out.writeShort(indices.size());
        for (Integer idx : indices) {
            out.writeInt(idx);
        }
    }

    private static List<Integer> readIndexList(DataInputStream in) throws IOException {
        int count = in.readUnsignedShort();
        if (count > MAX_INDEX_LIST_SIZE) {
            throw new IllegalArgumentException("Index list too large: " + count);
        }
        if (count == 0) {
            return Collections.emptyList();
        }
        List<Integer> list = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            list.add(in.readInt());
        }
        return Collections.unmodifiableList(list);
    }
}
