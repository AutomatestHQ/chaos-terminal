/* SPDX-License-Identifier: MIT */
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Clean-room mTLS 1.3 mobile companion frame for render-feed goal-gate inspection and spatial frame-pin markup.
 * Bounded to &lt;= 48 KiB UTF-8, Caliber v2.0 Dark/Light tokens (0% legacy Sapphire), and ANSI/OSC-52 sanitized.
 */
public final class RenderFeedReviewMarkupFrame {

    public static final int MAX_FRAME_UTF8_BYTES = 49_152;
    public static final Set<String> ALLOWED_CALIBER_HEX = Set.of(
            "#0F172A", "#162033", "#C4162A", "#526378", "#F2F7FC", "#FFFFFF", "#181D27"
    );
    private static final String FORBIDDEN_SAPPHIRE = "#" + "0055" + "96";

    private RenderFeedReviewMarkupFrame() {
    }

    public record GateCheckpoint(String stage, boolean passed, int blockingCount, String badgeHex) {
        public GateCheckpoint {
            if (!"edit".equals(stage) && !"done".equals(stage)) {
                throw new IllegalArgumentException("stage must be edit or done");
            }
            if (blockingCount < 0) {
                throw new IllegalArgumentException("blockingCount must be >= 0");
            }
            String normHex = Objects.requireNonNull(badgeHex, "badgeHex").trim().toUpperCase(Locale.ROOT);
            if (FORBIDDEN_SAPPHIRE.equals(normHex) || !ALLOWED_CALIBER_HEX.contains(normHex)) {
                throw new IllegalArgumentException("Forbidden or non-Caliber Chaos token: " + badgeHex);
            }
            badgeHex = normHex;
        }
    }

    public record FramePin(int frameIndex, double xNorm, double yNorm, String targetNodeId, String note) {
        public FramePin {
            if (frameIndex < 0) {
                throw new IllegalArgumentException("frameIndex must be >= 0");
            }
            if (!Double.isFinite(xNorm) || !Double.isFinite(yNorm)
                    || xNorm < 0.0 || xNorm > 1.0 || yNorm < 0.0 || yNorm > 1.0) {
                throw new IllegalArgumentException("Normalized pin coordinates must lie within [0.0, 1.0]");
            }
            xNorm = xNorm == 0.0 ? 0.0 : xNorm;
            yNorm = yNorm == 0.0 ? 0.0 : yNorm;
            targetNodeId = sanitizeReviewNote(Objects.requireNonNull(targetNodeId, "targetNodeId"), 64);
            note = sanitizeReviewNote(Objects.requireNonNull(note, "note"), 512);
        }
    }

    public static String sanitizeReviewNote(String raw, int maxChars) {
        if (maxChars < 0) {
            throw new IllegalArgumentException("maxChars must be >= 0");
        }
        String stripped = stripBidiControls(
                OntologyRcaHypothesisHudInspector.stripAnsiAndControls(Objects.requireNonNull(raw, "raw")))
                .strip();
        if (maxChars == 0 || stripped.isEmpty()) {
            return "";
        }
        if (stripped.length() <= maxChars) {
            return stripped;
        }
        int cut = maxChars;
        if (Character.isHighSurrogate(stripped.charAt(cut - 1))) {
            cut--;
        }
        return stripped.substring(0, cut).stripTrailing();
    }

    private static String stripBidiControls(String s) {
        StringBuilder out = null;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if ((ch >= '\u202A' && ch <= '\u202E') || (ch >= '\u2066' && ch <= '\u2069')) {
                if (out == null) {
                    out = new StringBuilder(s.length());
                    out.append(s, 0, i);
                }
            } else if (out != null) {
                out.append(ch);
            }
        }
        return out == null ? s : out.toString();
    }

    public static String encodeBoundedJson(
            String sessionId,
            String takeDigestSha256,
            List<GateCheckpoint> gates,
            List<FramePin> pins
    ) {
        String cleanSession = sanitizeReviewNote(sessionId, 64);
        String cleanDigest = sanitizeReviewNote(takeDigestSha256, 72);
        List<GateCheckpoint> safeGates = List.copyOf(Objects.requireNonNull(gates, "gates"));
        List<FramePin> safePins = List.copyOf(Objects.requireNonNull(pins, "pins"));

        String gatesJson = serializeGates(safeGates);
        String prefixFalse = buildPrefix(cleanSession, cleanDigest, false, gatesJson);
        String prefixTrue = buildPrefix(cleanSession, cleanDigest, true, gatesJson);
        String suffix = "]}";

        int prefixBudget = Math.max(
                prefixFalse.getBytes(StandardCharsets.UTF_8).length,
                prefixTrue.getBytes(StandardCharsets.UTF_8).length);
        int maxPinsBytes = MAX_FRAME_UTF8_BYTES - prefixBudget - suffix.getBytes(StandardCharsets.UTF_8).length;
        if (maxPinsBytes < 0) {
            throw new IllegalArgumentException("Header metadata exceeds 48 KiB frame cap");
        }

        StringBuilder pinsJson = new StringBuilder(Math.min(4096, Math.max(64, maxPinsBytes)));
        int usedBytes = 0;
        boolean truncated = false;
        for (FramePin p : safePins) {
            String entry = "{\"frame\":" + p.frameIndex()
                    + ",\"x\":" + String.format(Locale.ROOT, "%.4f", p.xNorm())
                    + ",\"y\":" + String.format(Locale.ROOT, "%.4f", p.yNorm())
                    + ",\"target\":\"" + esc(p.targetNodeId())
                    + "\",\"note\":\"" + esc(p.note()) + "\"}";
            int comma = usedBytes > 0 ? 1 : 0;
            int entryBytes = entry.getBytes(StandardCharsets.UTF_8).length;
            if (usedBytes + comma + entryBytes > maxPinsBytes) {
                truncated = true;
                break;
            }
            if (comma > 0) {
                pinsJson.append(',');
            }
            pinsJson.append(entry);
            usedBytes += comma + entryBytes;
        }

        String json = (truncated ? prefixTrue : prefixFalse) + pinsJson + suffix;
        if (json.getBytes(StandardCharsets.UTF_8).length > MAX_FRAME_UTF8_BYTES) {
            throw new IllegalArgumentException("Header metadata exceeds 48 KiB frame cap");
        }
        return json;
    }

    private static String buildPrefix(String sessionId, String digest, boolean truncated, String gatesJson) {
        return "{\"type\":\"render.review_markup.v1\",\"sessionId\":\"" + esc(sessionId)
                + "\",\"takeSha256\":\"" + esc(digest)
                + "\",\"truncated\":" + truncated
                + ",\"gates\":[" + gatesJson + "],\"pins\":[";
    }

    private static String serializeGates(List<GateCheckpoint> gates) {
        StringBuilder sb = new StringBuilder(gates.size() > 64 ? 4096 : Math.max(64, gates.size() * 64));
        int utf8Bytes = 0;
        for (int i = 0; i < gates.size(); i++) {
            GateCheckpoint g = gates.get(i);
            String entry = (i > 0 ? "," : "")
                    + "{\"stage\":\"" + g.stage()
                    + "\",\"passed\":" + g.passed()
                    + ",\"blockingCount\":" + g.blockingCount()
                    + ",\"badgeHex\":\"" + g.badgeHex() + "\"}";
            utf8Bytes += entry.getBytes(StandardCharsets.UTF_8).length;
            if (utf8Bytes > MAX_FRAME_UTF8_BYTES) {
                throw new IllegalArgumentException("Header metadata exceeds 48 KiB frame cap");
            }
            sb.append(entry);
        }
        return sb.toString();
    }

    private static String esc(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (Character.isHighSurrogate(ch)) {
                if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                    sb.append(ch).append(s.charAt(++i));
                } else {
                    sb.append("\\ufffd");
                }
                continue;
            }
            if (Character.isLowSurrogate(ch)) {
                sb.append("\\ufffd");
                continue;
            }
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20 || (ch >= 0x7F && ch <= 0x9F)) {
                        sb.append(' ');
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        return sb.toString();
    }
}
