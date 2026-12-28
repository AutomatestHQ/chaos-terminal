/* SPDX-License-Identifier: MIT */
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Compact mTLS 1.3 terminal scrollback grounded-span audit frame (&lt;= 4,096 UTF-8 bytes, 0 SIGWINCH).
 * Uses Caliber v2.0 tokens (#00335C exact, #162033 fuzzy, #C4162A quarantined; 0% legacy Sapphire).
 */
public final class GroundedLogSpanAuditFrame {

    public static final int MAX_WIRE_FRAME_BYTES = 4096;
    public static final String BADGE_EXACT_HEX = "#00335C";
    public static final String BADGE_FUZZY_HEX = "#162033";
    public static final String BADGE_QUARANTINED_HEX = "#C4162A";

    private static final String FORBIDDEN_SAPPHIRE = "#" + "0055" + "96";
    private static final Set<String> ALLOWED_BADGE_HEX = Set.of(
            BADGE_EXACT_HEX, BADGE_FUZZY_HEX, BADGE_QUARANTINED_HEX
    );

    private GroundedLogSpanAuditFrame() {
    }

    public record GroundedTerminalSpan(
            String spanClass,
            String matchedText,
            int startPos,
            int endPos,
            String status,
            String badgeHex) {
        public GroundedTerminalSpan {
            Objects.requireNonNull(spanClass, "spanClass");
            Objects.requireNonNull(matchedText, "matchedText");
            Objects.requireNonNull(status, "status");
            String normHex = Objects.requireNonNull(badgeHex, "badgeHex").trim().toUpperCase(Locale.ROOT);
            if (FORBIDDEN_SAPPHIRE.equals(normHex) || !ALLOWED_BADGE_HEX.contains(normHex)) {
                throw new IllegalArgumentException("Forbidden or non-Caliber badge token: " + badgeHex);
            }
            if (!(startPos == -1 && endPos == -1) && (startPos < 0 || endPos < startPos)) {
                throw new IllegalArgumentException("Invalid span offset range: [" + startPos + ", " + endPos + ")");
            }
            badgeHex = normHex;
        }
    }

    public static String stripAnsiControlSequences(String rawPtyText) {
        if (rawPtyText == null || rawPtyText.isEmpty()) {
            return "";
        }
        String noAnsi = OntologyRcaHypothesisHudInspector.stripAnsiAndControls(rawPtyText);
        StringBuilder clean = new StringBuilder(noAnsi.length());
        for (int i = 0; i < noAnsi.length(); i++) {
            char c = noAnsi.charAt(i);
            if (c == '\n' || c == '\t' || (c >= 0x20 && c != 0x7F)) {
                clean.append(c);
            }
        }
        return clean.toString();
    }

    public static List<GroundedTerminalSpan> groundDiagnosticSpans(
            String rawScrollback, List<String[]> classAndSnippetPairs) {
        Objects.requireNonNull(classAndSnippetPairs, "classAndSnippetPairs");
        String clean = stripAnsiControlSequences(rawScrollback);
        FoldedText folded = foldWhitespaceAndLower(clean);
        List<GroundedTerminalSpan> results = new ArrayList<>();
        int cursor = 0;
        for (String[] pair : classAndSnippetPairs) {
            if (pair == null || pair.length < 2) {
                continue;
            }
            String cls = sanitizeToken(pair[0]);
            String rawNeedle = stripAnsiControlSequences(pair[1]).trim();
            if (cls.isEmpty() || rawNeedle.isEmpty()) {
                continue;
            }
            int exactIdx = clean.indexOf(rawNeedle, cursor);
            if (exactIdx < 0) {
                exactIdx = clean.indexOf(rawNeedle);
            }
            if (exactIdx >= 0) {
                int end = exactIdx + rawNeedle.length();
                cursor = Math.max(cursor, end);
                results.add(new GroundedTerminalSpan(
                        cls, clean.substring(exactIdx, end), exactIdx, end, "match_exact", BADGE_EXACT_HEX));
                continue;
            }
            String foldedNeedle = foldWhitespaceAndLower(rawNeedle).text();
            int ciIdx = foldedNeedle.isEmpty() ? -1 : folded.text().indexOf(foldedNeedle);
            if (ciIdx >= 0) {
                int startPos = folded.origStarts()[ciIdx];
                int endPos = folded.origEnds()[ciIdx + foldedNeedle.length() - 1];
                results.add(new GroundedTerminalSpan(
                        cls, clean.substring(startPos, endPos), startPos, endPos, "match_fuzzy", BADGE_FUZZY_HEX));
            } else {
                results.add(new GroundedTerminalSpan(
                        cls, rawNeedle, -1, -1, "quarantined", BADGE_QUARANTINED_HEX));
            }
        }
        return List.copyOf(results);
    }

    public static byte[] encodeWireFrame(String sessionId, List<GroundedTerminalSpan> spans) {
        Objects.requireNonNull(spans, "spans");
        String safeSession = sanitizeToken(sessionId);
        if (safeSession.isEmpty()) {
            throw new IllegalArgumentException("sessionId required");
        }
        String prefix = "{\"type\":\"GROUNDED_SPAN_AUDIT\",\"session\":\"" + safeSession + "\",\"spans\":[";
        String suffix = "]}";
        int prefixBytes = prefix.getBytes(StandardCharsets.UTF_8).length;
        int suffixBytes = suffix.getBytes(StandardCharsets.UTF_8).length;
        int maxSpansBytes = MAX_WIRE_FRAME_BYTES - prefixBytes - suffixBytes;
        if (maxSpansBytes < 0) {
            throw new IllegalStateException("Encoded frame exceeds 4096-byte mTLS cap");
        }

        StringBuilder body = new StringBuilder(Math.min(1024, Math.max(64, maxSpansBytes)));
        int usedBytes = 0;
        for (GroundedTerminalSpan sp : spans) {
            Objects.requireNonNull(sp, "span");
            String cleanClass = stripAnsiControlSequences(sp.spanClass());
            String cleanText = truncateCodePoints(stripAnsiControlSequences(sp.matchedText()), 96);
            String cleanStatus = stripAnsiControlSequences(sp.status());
            String entry = "{\"c\":\"" + jsonEsc(cleanClass)
                    + "\",\"t\":\"" + jsonEsc(cleanText)
                    + "\",\"s\":" + sp.startPos()
                    + ",\"e\":" + sp.endPos()
                    + ",\"m\":\"" + jsonEsc(cleanStatus)
                    + "\",\"b\":\"" + sp.badgeHex() + "\"}";
            int comma = usedBytes > 0 ? 1 : 0;
            int entryBytes = entry.getBytes(StandardCharsets.UTF_8).length;
            if (usedBytes + comma + entryBytes > maxSpansBytes) {
                break;
            }
            if (comma > 0) {
                body.append(',');
            }
            body.append(entry);
            usedBytes += comma + entryBytes;
        }
        byte[] encoded = (prefix + body + suffix).getBytes(StandardCharsets.UTF_8);
        if (encoded.length > MAX_WIRE_FRAME_BYTES) {
            throw new IllegalStateException("Encoded frame exceeds 4096-byte mTLS cap");
        }
        return encoded;
    }

    private record FoldedText(String text, int[] origStarts, int[] origEnds) {
    }

    private static FoldedText foldWhitespaceAndLower(String s) {
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int[] starts = new int[n];
        int[] ends = new int[n];
        int outLen = 0;
        boolean inSpace = false;
        int i = 0;
        while (i < n) {
            int cp = s.codePointAt(i);
            int charCount = Character.charCount(cp);
            if (Character.isWhitespace(cp)) {
                if (!inSpace) {
                    out.append(' ');
                    if (outLen >= starts.length) {
                        starts = Arrays.copyOf(starts, starts.length * 2 + 1);
                        ends = Arrays.copyOf(ends, ends.length * 2 + 1);
                    }
                    starts[outLen] = i;
                    ends[outLen] = i + charCount;
                    outLen++;
                    inSpace = true;
                } else {
                    ends[outLen - 1] = i + charCount;
                }
            } else {
                inSpace = false;
                String lower = new String(Character.toChars(cp)).toLowerCase(Locale.ROOT);
                for (int k = 0; k < lower.length(); k++) {
                    if (outLen >= starts.length) {
                        starts = Arrays.copyOf(starts, starts.length * 2 + 1);
                        ends = Arrays.copyOf(ends, ends.length * 2 + 1);
                    }
                    out.append(lower.charAt(k));
                    starts[outLen] = i;
                    ends[outLen] = i + charCount;
                    outLen++;
                }
            }
            i += charCount;
        }
        return new FoldedText(out.toString(), starts, ends);
    }

    private static String truncateCodePoints(String s, int maxCp) {
        if (s == null || maxCp <= 0 || s.isEmpty()) {
            return "";
        }
        if (s.codePointCount(0, s.length()) <= maxCp) {
            return s;
        }
        int endIdx = s.offsetByCodePoints(0, maxCp);
        return s.substring(0, endIdx);
    }

    private static String sanitizeToken(String s) {
        if (s == null) {
            return "";
        }
        return stripAnsiControlSequences(s).replaceAll("[^A-Za-z0-9._:-]", "");
    }

    private static String jsonEsc(String s) {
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
