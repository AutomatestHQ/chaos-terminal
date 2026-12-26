package io.shafthq.chaosterm.core;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Compact mTLS 1.3 architecture drift and .finalize.json receipt HUD formatter.
 * Enforces the 48 KiB frame cap, strict UTF-8 &amp; escaped-blob guards, 4-color Caliber
 * status keys, soft-wrap portrait rows, API 29 zero-desugar stdlib compatibility, and
 * zero SIGWINCH resize side effects.
 */
public final class ArchitectureDriftReceiptHud {

    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_PORTRAIT_WRAP_COLS = 36;
    private static final Pattern SHA256_HEX = Pattern.compile("^[0-9a-f]{64}$");

    private ArchitectureDriftReceiptHud() {}

    public enum StatusColorKey {
        PASS_GREEN,
        WARN_AMBER,
        FAIL_CRIMSON,
        IDLE_MUTED
    }

    public record GateRow(String gateName, boolean passed) {
        public GateRow {
            Objects.requireNonNull(gateName, "gateName");
            if (isNullOrBlank(gateName)) {
                throw new IllegalArgumentException("gateName must be non-empty");
            }
            rejectLeakedPayload(gateName, "gateName");
        }
    }

    public record ReceiptSummary(
            String artifactName,
            String artifactSha256,
            int cyclesCount,
            int newBlockingDriftCount,
            boolean rtlSafe,
            List<GateRow> gates
    ) {
        public ReceiptSummary {
            Objects.requireNonNull(artifactName, "artifactName");
            Objects.requireNonNull(artifactSha256, "artifactSha256");
            Objects.requireNonNull(gates, "gates");
            if (isNullOrBlank(artifactName)) {
                throw new IllegalArgumentException("artifactName must be non-empty");
            }
            rejectLeakedPayload(artifactName, "artifactName");
            String normSha = artifactSha256.trim().toLowerCase(Locale.ROOT);
            if (!SHA256_HEX.matcher(normSha).matches()) {
                throw new IllegalArgumentException("Invalid 64-hex artifactSha256");
            }
            if (cyclesCount < 0 || newBlockingDriftCount < 0) {
                throw new IllegalArgumentException("Counts must be non-negative");
            }
            artifactName = artifactName.trim();
            artifactSha256 = normSha;
            List<GateRow> copy = new ArrayList<>(gates.size());
            for (GateRow g : gates) {
                copy.add(Objects.requireNonNull(g, "gateRow"));
            }
            gates = Collections.unmodifiableList(copy);
        }

        public int passedGatesCount() {
            int c = 0;
            for (GateRow g : gates) {
                if (g.passed()) {
                    c++;
                }
            }
            return c;
        }
    }

    public record HudCardPayload(
            StatusColorKey statusKey,
            String singleLineBadge,
            List<String> portraitLines,
            int utf8ByteLength,
            boolean sigwinchTriggered
    ) {
        public HudCardPayload {
            Objects.requireNonNull(statusKey, "statusKey");
            Objects.requireNonNull(singleLineBadge, "singleLineBadge");
            Objects.requireNonNull(portraitLines, "portraitLines");
            portraitLines = Collections.unmodifiableList(new ArrayList<>(portraitLines));
        }
    }

    public static void assertWithinMtlsFrameCap(byte[] rawPayload) {
        Objects.requireNonNull(rawPayload, "rawPayload");
        if (rawPayload.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalArgumentException(
                    "Receipt payload " + rawPayload.length + " B exceeds 48 KiB mTLS cap (" + MAX_MTLS_FRAME_BYTES + " B)"
            );
        }
        String text = decodeStrictUtf8(rawPayload);
        if (containsForbiddenLeak(text)) {
            throw new IllegalArgumentException("Receipt frame must not embed raw source or SVG blobs");
        }
    }

    public static HudCardPayload renderHudCard(ReceiptSummary summary, int portraitCols) {
        Objects.requireNonNull(summary, "summary");
        int cols = Math.max(MIN_PORTRAIT_WRAP_COLS, portraitCols);
        int passed = summary.passedGatesCount();
        int total = summary.gates().size();
        boolean allGatesOk = (total > 0) && (passed == total);

        StatusColorKey colorKey;
        if (!allGatesOk || summary.newBlockingDriftCount() > 0 || !summary.rtlSafe()) {
            colorKey = StatusColorKey.FAIL_CRIMSON;
        } else if (summary.cyclesCount() > 0) {
            colorKey = StatusColorKey.WARN_AMBER;
        } else {
            colorKey = StatusColorKey.PASS_GREEN;
        }

        String rtlToken = summary.rtlSafe() ? "ok" : "fail";
        String badge = "cycles:" + summary.cyclesCount()
                + " | drift:+" + summary.newBlockingDriftCount()
                + " | gates:" + passed + "/" + total
                + " | rtl:" + rtlToken;

        List<String> rows = new ArrayList<>();
        rows.addAll(softWrapWords(
                "file " + summary.artifactName() + " sha256:" + summary.artifactSha256().substring(0, 12),
                cols));
        rows.addAll(softWrapWords(badge, cols));
        for (GateRow g : summary.gates()) {
            String row = (g.passed() ? "[OK] " : "[FAIL] ") + g.gateName();
            rows.addAll(softWrapWords(row, cols));
        }

        String joined = String.join("\n", rows);
        byte[] utf8 = joined.getBytes(StandardCharsets.UTF_8);
        assertWithinMtlsFrameCap(utf8);
        return new HudCardPayload(colorKey, badge, rows, utf8.length, false);
    }

    public static List<String> softWrapWords(String text, int maxCols) {
        if (text == null) {
            return Collections.emptyList();
        }
        int colCap = Math.max(1, maxCols);
        String trimmed = text.trim();
        if (trimmed.isEmpty()) {
            return Collections.emptyList();
        }
        String[] words = trimmed.split("\\s+");
        List<String> out = new ArrayList<>();
        StringBuilder line = new StringBuilder();
        int lineCols = 0;
        for (String w : words) {
            if (w.isEmpty()) {
                continue;
            }
            int wordCols = w.codePointCount(0, w.length());
            if (wordCols > colCap) {
                if (lineCols > 0) {
                    out.add(line.toString());
                    line.setLength(0);
                    lineCols = 0;
                }
                int idx = 0;
                while (idx < w.length()) {
                    int end = idx;
                    int chunkCols = 0;
                    while (end < w.length() && chunkCols < colCap) {
                        end += Character.charCount(w.codePointAt(end));
                        chunkCols++;
                    }
                    if (end < w.length()) {
                        out.add(w.substring(idx, end));
                    } else {
                        line.append(w, idx, end);
                        lineCols = chunkCols;
                    }
                    idx = end;
                }
            } else if (lineCols == 0) {
                line.append(w);
                lineCols = wordCols;
            } else if (lineCols + 1 + wordCols <= colCap) {
                line.append(' ').append(w);
                lineCols += 1 + wordCols;
            } else {
                out.add(line.toString());
                line.setLength(0);
                line.append(w);
                lineCols = wordCols;
            }
        }
        if (lineCols > 0) {
            out.add(line.toString());
        }
        return Collections.unmodifiableList(out);
    }

    private static String decodeStrictUtf8(byte[] rawPayload) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(rawPayload))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Receipt payload contains invalid UTF-8", ex);
        }
    }

    private static boolean containsForbiddenLeak(String raw) {
        String cur = stripFormatChars(raw);
        for (int pass = 0; pass < 3; pass++) {
            String lower = cur.toLowerCase(Locale.ROOT);
            if (lower.contains("\"raw_source\"") || lower.contains("<svg")) {
                return true;
            }
            String next = stripFormatChars(unescapeJsonAndHtmlEntities(cur));
            if (next.equals(cur)) {
                break;
            }
            cur = next;
        }
        String finalLower = cur.toLowerCase(Locale.ROOT);
        return finalLower.contains("\"raw_source\"") || finalLower.contains("<svg");
    }

    private static String stripFormatChars(String s) {
        StringBuilder out = null;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            int cc = Character.charCount(cp);
            if (Character.getType(cp) == Character.FORMAT) {
                if (out == null) {
                    out = new StringBuilder(s.length());
                    out.append(s, 0, i);
                }
            } else if (out != null) {
                out.appendCodePoint(cp);
            }
            i += cc;
        }
        return out == null ? s : out.toString();
    }

    private static String unescapeJsonAndHtmlEntities(String s) {
        int n = s.length();
        StringBuilder out = new StringBuilder(n);
        int i = 0;
        while (i < n) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < n) {
                char nxt = s.charAt(i + 1);
                if (nxt == '"' || nxt == '\\' || nxt == '/') {
                    out.append(nxt);
                    i += 2;
                    continue;
                }
                if ((nxt == 'u' || nxt == 'U') && i + 5 < n) {
                    int cp = parseHex(s, i + 2, 4);
                    if (cp >= 0) {
                        out.append((char) cp);
                        i += 6;
                        continue;
                    }
                }
            } else if (c == '&' && i + 3 < n) {
                if (s.regionMatches(true, i, "&lt;", 0, 4)) {
                    out.append('<');
                    i += 4;
                    continue;
                }
                if (i + 4 < n && s.regionMatches(true, i, "&amp;", 0, 5)) {
                    out.append('&');
                    i += 5;
                    continue;
                }
                if (i + 5 < n && s.regionMatches(true, i, "&quot;", 0, 6)) {
                    out.append('"');
                    i += 6;
                    continue;
                }
                if (s.charAt(i + 1) == '#') {
                    boolean hex = (s.charAt(i + 2) == 'x' || s.charAt(i + 2) == 'X');
                    int p = i + (hex ? 3 : 2);
                    boolean sawDigit = false;
                    int sigDigits = 0;
                    int val = 0;
                    while (p < n) {
                        char ch = s.charAt(p);
                        int d = hex
                                ? Character.digit(ch, 16)
                                : (ch >= '0' && ch <= '9' ? ch - '0' : -1);
                        if (d < 0) {
                            break;
                        }
                        sawDigit = true;
                        if (d != 0 || sigDigits > 0) {
                            if (sigDigits < 7) {
                                val = hex ? ((val << 4) | d) : (val * 10 + d);
                            }
                            sigDigits++;
                        }
                        p++;
                    }
                    if (sawDigit && p < n && s.charAt(p) == ';' && sigDigits <= 6 && Character.isValidCodePoint(val)) {
                        out.appendCodePoint(val);
                        i = p + 1;
                        continue;
                    }
                }
            }
            out.append(c);
            i++;
        }
        return out.toString();
    }

    private static int parseHex(String s, int start, int len) {
        int val = 0;
        for (int k = 0; k < len; k++) {
            int d = Character.digit(s.charAt(start + k), 16);
            if (d < 0) {
                return -1;
            }
            val = (val << 4) | d;
        }
        return val;
    }

    private static boolean isNullOrBlank(String s) {
        if (s == null) {
            return true;
        }
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isWhitespace(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static void rejectLeakedPayload(String value, String field) {
        for (int i = 0; i < value.length(); ) {
            int cp = value.codePointAt(i);
            if (cp <= 0xFFFF && Character.isSurrogate((char) cp)) {
                throw new IllegalArgumentException(field + " must not contain lone surrogates");
            }
            int type = Character.getType(cp);
            if (Character.isISOControl(cp)
                    || type == Character.FORMAT
                    || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR) {
                throw new IllegalArgumentException(field + " must not contain control characters");
            }
            i += Character.charCount(cp);
        }
        if (containsForbiddenLeak(value)) {
            throw new IllegalArgumentException(field + " must not embed raw source or SVG blobs");
        }
    }
}
