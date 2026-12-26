package io.shafthq.chaosterm.server.design;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Pure-JDK 17 binary wire frame carrying compact Astryx-assimilated design-vibe
 * and Night Watch INV15/DEC-29 review receipts over mTLS 1.3 without SIGWINCH.
 * Frozen baseline: versionName 4.3.5 / versionCode 31.
 */
public final class DesignVibeAndNightWatchBriefFrame {

    public static final int MAGIC = 0x43544153;
    public static final byte VERSION = 1;
    public static final int MAX_WIRE_BYTES = 4096;
    public static final int MTLS_CEILING_BYTES = 49152;
    public static final int MAX_HUD_LINE_CHARS = 160;
    public static final int MAX_REMEDY_IDS = 32;
    public static final String FROZEN_VERSION_NAME = "4.3.5";
    public static final int FROZEN_VERSION_CODE = 31;
    public static final String ACCENT_GARNET_HEX = "#C4162A";

    private static final Pattern SAFE_ID = Pattern.compile("^[A-Za-z0-9._:-]{1,64}$");

    public enum NightWatchRole {
        PM(0),
        REVIEWER(1),
        VIBE_TEST_RUNNER(2),
        VIBE_TEST_DEBUGGER(3),
        COMPONENT_AUDITOR(4),
        DEAD_CODE(5),
        DESIGNER(6);

        private final int code;

        NightWatchRole(int code) {
            this.code = code;
        }

        public int code() {
            return code;
        }

        public static NightWatchRole fromCode(int code) {
            for (NightWatchRole role : values()) {
                if (role.code == code) {
                    return role;
                }
            }
            throw new IllegalArgumentException("Unknown NightWatchRole code: " + code);
        }
    }

    public enum DrawerBadge {
        ACTIVE_BRIGHT_GREEN("#10B981"),
        ATTENTION_AMBER("#D97706"),
        ALERT_RED(ACCENT_GARNET_HEX),
        INACTIVE_DIM_PARKED("#64748B");

        private final String hexColor;

        DrawerBadge(String hexColor) {
            this.hexColor = hexColor;
        }

        public String hexColor() {
            return hexColor;
        }
    }

    private final String runId;
    private final NightWatchRole nightWatchRole;
    private final int reviewGeneration;
    private final int introducedBlockingCount;
    private final int preExistingCount;
    private final int openDecisionCount;
    private final int decisionsPerElementMillis;
    private final int semanticTokenPermille;
    private final int escapeHatchCount;
    private final int blankTemplateCount;
    private final int antiSlopViolations;
    private final long updatedEpochMs;
    private final List<String> openRemedyIds;

    public DesignVibeAndNightWatchBriefFrame(
            String runId,
            NightWatchRole nightWatchRole,
            int reviewGeneration,
            int introducedBlockingCount,
            int preExistingCount,
            int openDecisionCount,
            int decisionsPerElementMillis,
            int semanticTokenPermille,
            int escapeHatchCount,
            int blankTemplateCount,
            int antiSlopViolations,
            long updatedEpochMs,
            List<String> openRemedyIds) {
        this.runId = requireSafeId(runId, "runId");
        this.nightWatchRole = Objects.requireNonNull(nightWatchRole, "nightWatchRole");
        if (reviewGeneration < 1 || reviewGeneration > 99) {
            throw new IllegalArgumentException("reviewGeneration out of range: " + reviewGeneration);
        }
        if (semanticTokenPermille < 0 || semanticTokenPermille > 1000) {
            throw new IllegalArgumentException("semanticTokenPermille out of range: " + semanticTokenPermille);
        }
        if (updatedEpochMs < 0L) {
            throw new IllegalArgumentException("updatedEpochMs must be non-negative");
        }
        this.reviewGeneration = reviewGeneration;
        this.introducedBlockingCount = requireNonNegative(introducedBlockingCount, "introducedBlockingCount");
        this.preExistingCount = requireNonNegative(preExistingCount, "preExistingCount");
        this.openDecisionCount = requireNonNegative(openDecisionCount, "openDecisionCount");
        this.decisionsPerElementMillis = requireNonNegative(decisionsPerElementMillis, "decisionsPerElementMillis");
        this.semanticTokenPermille = semanticTokenPermille;
        this.escapeHatchCount = requireNonNegative(escapeHatchCount, "escapeHatchCount");
        this.blankTemplateCount = requireNonNegative(blankTemplateCount, "blankTemplateCount");
        this.antiSlopViolations = requireNonNegative(antiSlopViolations, "antiSlopViolations");
        this.updatedEpochMs = updatedEpochMs;
        List<String> src = Objects.requireNonNull(openRemedyIds, "openRemedyIds");
        if (src.size() > MAX_REMEDY_IDS) {
            throw new IllegalArgumentException("openRemedyIds exceeds MAX_REMEDY_IDS");
        }
        List<String> cleaned = new ArrayList<>(src.size());
        for (String r : src) {
            cleaned.add(requireSafeId(r, "remedyId"));
        }
        this.openRemedyIds = List.copyOf(cleaned);
    }

    private static String requireSafeId(String value, String field) {
        Objects.requireNonNull(value, field);
        if (!SAFE_ID.matcher(value).matches() || value.contains("..")) {
            throw new IllegalArgumentException("Invalid or PII-unsafe " + field);
        }
        return value;
    }

    private static int requireNonNegative(int v, String field) {
        if (v < 0) {
            throw new IllegalArgumentException(field + " must be >= 0");
        }
        return v;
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

    public String runId() {
        return runId;
    }

    public NightWatchRole nightWatchRole() {
        return nightWatchRole;
    }

    public int reviewGeneration() {
        return reviewGeneration;
    }

    public int introducedBlockingCount() {
        return introducedBlockingCount;
    }

    public int preExistingCount() {
        return preExistingCount;
    }

    public int openDecisionCount() {
        return openDecisionCount;
    }

    public int decisionsPerElementMillis() {
        return decisionsPerElementMillis;
    }

    public int semanticTokenPermille() {
        return semanticTokenPermille;
    }

    public int escapeHatchCount() {
        return escapeHatchCount;
    }

    public int blankTemplateCount() {
        return blankTemplateCount;
    }

    public int antiSlopViolations() {
        return antiSlopViolations;
    }

    public long updatedEpochMs() {
        return updatedEpochMs;
    }

    public List<String> openRemedyIds() {
        return openRemedyIds;
    }

    public DrawerBadge resolveDrawerBadge() {
        if ((introducedBlockingCount > 0 && reviewGeneration >= 3) || blankTemplateCount > 0) {
            return DrawerBadge.ALERT_RED;
        }
        if (introducedBlockingCount > 0 || antiSlopViolations > 0 || escapeHatchCount > 0) {
            return DrawerBadge.ATTENTION_AMBER;
        }
        if (introducedBlockingCount == 0 && semanticTokenPermille >= 950 && decisionsPerElementMillis <= 1850) {
            return DrawerBadge.ACTIVE_BRIGHT_GREEN;
        }
        return DrawerBadge.INACTIVE_DIM_PARKED;
    }

    public String formatZeroPiiHudLine() {
        DrawerBadge badge = resolveDrawerBadge();
        String line = String.format(
                Locale.ROOT,
                "NW:%s GEN:%d BLK:%d PRE:%d DEC:%.2f TOK:%.1f%% ESC:%d BADGE:%s",
                nightWatchRole.name(),
                reviewGeneration,
                introducedBlockingCount,
                preExistingCount,
                decisionsPerElementMillis / 1000.0,
                semanticTokenPermille / 10.0,
                escapeHatchCount,
                badge.name());
        return line.length() <= MAX_HUD_LINE_CHARS ? line : line.substring(0, MAX_HUD_LINE_CHARS);
    }

    public byte[] encode() {
        byte[] runBytes = runId.getBytes(StandardCharsets.UTF_8);
        List<byte[]> remBytes = new ArrayList<>(openRemedyIds.size());
        int total = 4 + 1 + 1 + 1 + 1 + (8 * 4) + 8 + 2 + runBytes.length + 2;
        for (String rem : openRemedyIds) {
            byte[] b = rem.getBytes(StandardCharsets.UTF_8);
            remBytes.add(b);
            total += 2 + b.length;
        }
        if (total > MAX_WIRE_BYTES) {
            throw new IllegalStateException("Frame exceeds 4096 B cap: " + total);
        }
        ByteBuffer buf = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN);
        buf.putInt(MAGIC);
        buf.put(VERSION);
        buf.put((byte) nightWatchRole.code());
        buf.put((byte) reviewGeneration);
        buf.put((byte) 0);
        buf.putInt(introducedBlockingCount);
        buf.putInt(preExistingCount);
        buf.putInt(openDecisionCount);
        buf.putInt(decisionsPerElementMillis);
        buf.putInt(semanticTokenPermille);
        buf.putInt(escapeHatchCount);
        buf.putInt(blankTemplateCount);
        buf.putInt(antiSlopViolations);
        buf.putLong(updatedEpochMs);
        buf.putShort((short) runBytes.length);
        buf.put(runBytes);
        buf.putShort((short) remBytes.size());
        for (byte[] rb : remBytes) {
            buf.putShort((short) rb.length);
            buf.put(rb);
        }
        return buf.array();
    }

    public static DesignVibeAndNightWatchBriefFrame decode(byte[] wire) {
        if (wire == null || wire.length < 53 || wire.length > MAX_WIRE_BYTES) {
            throw new IllegalArgumentException("Invalid CTAS wire length");
        }
        ByteBuffer buf = ByteBuffer.wrap(wire).order(ByteOrder.BIG_ENDIAN);
        if (buf.getInt() != MAGIC) {
            throw new IllegalArgumentException("Invalid CTAS magic");
        }
        if (buf.get() != VERSION) {
            throw new IllegalArgumentException("Unsupported CTAS version");
        }
        NightWatchRole role = NightWatchRole.fromCode(Byte.toUnsignedInt(buf.get()));
        int gen = Byte.toUnsignedInt(buf.get());
        if (buf.get() != 0) {
            throw new IllegalArgumentException("Non-zero reserved CTAS header byte");
        }
        int intro = buf.getInt();
        int pre = buf.getInt();
        int openDec = buf.getInt();
        int dpe = buf.getInt();
        int tok = buf.getInt();
        int esc = buf.getInt();
        int blank = buf.getInt();
        int slop = buf.getInt();
        long epoch = buf.getLong();
        int runLen = Short.toUnsignedInt(buf.getShort());
        if (runLen == 0 || runLen > 64 || buf.remaining() < runLen + 2) {
            throw new IllegalArgumentException("Corrupt runId field");
        }
        byte[] runBytes = new byte[runLen];
        buf.get(runBytes);
        int remCount = Short.toUnsignedInt(buf.getShort());
        if (remCount > MAX_REMEDY_IDS) {
            throw new IllegalArgumentException("Too many remedy IDs");
        }
        List<String> rems = new ArrayList<>(remCount);
        for (int i = 0; i < remCount; i++) {
            if (buf.remaining() < 2) {
                throw new IllegalArgumentException("Truncated remedy header");
            }
            int rLen = Short.toUnsignedInt(buf.getShort());
            if (rLen == 0 || rLen > 64 || buf.remaining() < rLen) {
                throw new IllegalArgumentException("Corrupt remedy entry");
            }
            byte[] rb = new byte[rLen];
            buf.get(rb);
            rems.add(decodeStrictUtf8(rb, "remedyId"));
        }
        if (buf.hasRemaining()) {
            throw new IllegalArgumentException("Trailing bytes in CTAS frame");
        }
        return new DesignVibeAndNightWatchBriefFrame(
                decodeStrictUtf8(runBytes, "runId"),
                role,
                gen,
                intro,
                pre,
                openDec,
                dpe,
                tok,
                esc,
                blank,
                slop,
                epoch,
                rems);
    }
}
