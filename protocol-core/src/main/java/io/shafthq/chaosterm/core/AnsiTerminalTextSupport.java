package io.shafthq.chaosterm.core;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Pure, stateless Unicode width, grapheme cluster, ASCII fast-path, CSI/SGR parameter,
 * xterm-256 palette, and OSC 99 chunk-decoding helpers extracted from {@link AnsiTerminalBuffer}.
 */
final class AnsiTerminalTextSupport {

    private AnsiTerminalTextSupport() {}

    /** Decoded OSC 52 clipboard payload cap (1 MiB). */
    static final int MAX_OSC52_DECODED_BYTES = 1 << 20;
    /** Base64 length that decodes to at most {@link #MAX_OSC52_DECODED_BYTES}. */
    static final int MAX_OSC52_BASE64_CHARS = ((MAX_OSC52_DECODED_BYTES + 2) / 3) * 4;
    static final int MAX_OSC7_PATH_CHARS = 4_096;
    static final int MAX_OSC52_OSC_CHARS = MAX_OSC52_BASE64_CHARS + 16;

    static boolean isUnsafeOscTextCodePoint(int cp) {
        if (cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F)) {
            return true;
        }
        return (cp >= 0x202A && cp <= 0x202E)
                || (cp >= 0x2066 && cp <= 0x2069)
                || cp == 0x200E || cp == 0x200F || cp == 0x061C
                || cp == 0x200B || cp == 0x2060 || cp == 0xFEFF || cp == 0x180E
                || (cp >= 0x2061 && cp <= 0x2064);
    }

    static String sanitizeOscText(String raw, int maxChars) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        StringBuilder sb = null;
        int n = raw.length();
        for (int i = 0; i < n; ) {
            int cp = raw.codePointAt(i);
            int cc = Character.charCount(cp);
            if (isUnsafeOscTextCodePoint(cp)) {
                if (sb == null) {
                    sb = new StringBuilder(n);
                    sb.append(raw, 0, i);
                }
            } else if (sb != null) {
                sb.appendCodePoint(cp);
            }
            i += cc;
        }
        String out = sb == null ? raw : sb.toString();
        if (out.length() > maxChars) {
            int end = maxChars;
            if (end > 0 && Character.isHighSurrogate(out.charAt(end - 1))) {
                end--;
            }
            out = out.substring(0, end);
        }
        return out;
    }

    static String decodeOsc7FileUri(String raw) {
        if (raw == null) {
            return null;
        }
        String uri = raw.trim();
        if (uri.length() < 8 || !uri.regionMatches(true, 0, "file://", 0, 7)) {
            return null;
        }
        int slash = uri.indexOf('/', 7);
        if (slash < 0) {
            return null;
        }
        String encodedPath = uri.substring(slash);
        int cut = encodedPath.indexOf('?');
        int hash = encodedPath.indexOf('#');
        if (hash >= 0 && (cut < 0 || hash < cut)) {
            cut = hash;
        }
        if (cut >= 0) {
            encodedPath = encodedPath.substring(0, cut);
        }
        if (encodedPath.length() > MAX_OSC7_PATH_CHARS * 3) {
            return null;
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(encodedPath.length());
        int n = encodedPath.length();
        for (int i = 0; i < n; i++) {
            char c = encodedPath.charAt(i);
            if (c == '%') {
                if (i + 2 >= n) {
                    return null;
                }
                int hi = Character.digit(encodedPath.charAt(i + 1), 16);
                int lo = Character.digit(encodedPath.charAt(i + 2), 16);
                if (hi < 0 || lo < 0) {
                    return null;
                }
                bytes.write((hi << 4) | lo);
                i += 2;
            } else if (c < 0x80) {
                bytes.write(c);
            } else {
                byte[] enc = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                if (Character.isHighSurrogate(c) && i + 1 < n) {
                    enc = encodedPath.substring(i, i + 2).getBytes(StandardCharsets.UTF_8);
                    i++;
                }
                bytes.write(enc, 0, enc.length);
            }
        }
        String decoded = strictUtf8(bytes.toByteArray());
        if (decoded == null) {
            return null;
        }
        String path = sanitizeOscText(decoded, Integer.MAX_VALUE);
        if (path.isEmpty() || path.charAt(0) != '/' || path.length() > MAX_OSC7_PATH_CHARS) {
            return null;
        }
        return path;
    }

    static String decodeOsc52Base64(String b64) {
        if (b64 == null || b64.length() > MAX_OSC52_BASE64_CHARS + 2) {
            return null;
        }
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(b64);
        } catch (IllegalArgumentException malformed) {
            return null;
        }
        if (raw.length > MAX_OSC52_DECODED_BYTES) {
            return null;
        }
        return strictUtf8(raw);
    }

    static String strictUtf8(byte[] raw) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(raw))
                    .toString();
        } catch (CharacterCodingException invalid) {
            return null;
        }
    }

    static String collapseDoubledEsc(String s) {
        if (s == null || s.indexOf("\u001b\u001b") < 0) {
            return s;
        }
        StringBuilder sb = new StringBuilder(s.length());
        int n = s.length();
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            sb.append(c);
            if (c == 0x1B && i + 1 < n && s.charAt(i + 1) == 0x1B) {
                i++;
            }
        }
        return sb.toString();
    }

    /** Unwraps tmux DCS-wrapped OSC 52 (`ESC P tmux; ESC ESC ] 52 ; ...`) or returns null. */
    static String unwrapTmuxDcsOsc52(String dcsPayload) {
        return unwrapTmuxDcsOsc(dcsPayload, "52");
    }

    /**
     * Unwraps tmux DCS-wrapped OSC 52 / 133 / 633 so split BEL/ST shell marks still dispatch
     * after passthrough. Returns the OSC payload without the leading ESC, or null.
     */
    static String unwrapTmuxDcsOsc(String dcsPayload) {
        String osc52 = unwrapTmuxDcsOsc(dcsPayload, "52");
        if (osc52 != null) {
            return osc52;
        }
        String osc133 = unwrapTmuxDcsOsc(dcsPayload, "133");
        if (osc133 != null) {
            return osc133;
        }
        return unwrapTmuxDcsOsc(dcsPayload, "633");
    }

    static String unwrapTmuxDcsOsc(String dcsPayload, String oscCode) {
        if (dcsPayload == null || dcsPayload.isEmpty() || oscCode == null || oscCode.isEmpty()) {
            return null;
        }
        String collapsed = collapseDoubledEsc(dcsPayload);
        String marker = "\u001b]" + oscCode + ";";
        int osc = collapsed.indexOf(marker);
        if (osc < 0) {
            String bare = "]" + oscCode + ";";
            osc = collapsed.indexOf(bare);
            if (osc < 0) {
                return null;
            }
            return collapsed.substring(osc + 1);
        }
        String rest = collapsed.substring(osc + 2);
        int bel = rest.indexOf('\u0007');
        int st = rest.indexOf("\u001b\\");
        int end = rest.length();
        if (bel >= 0) {
            end = Math.min(end, bel);
        }
        if (st >= 0) {
            end = Math.min(end, st);
        }
        return rest.substring(0, end);
    }

    static boolean isPurePrintableAscii(String s) {
        int n = s.length();
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c >= 0x7F) {
                return false;
            }
        }
        return true;
    }

    static String decodeOsc99SingleChunk(String rawPayload, boolean base64Encoded) {
        if (!base64Encoded || rawPayload.isEmpty()) {
            return rawPayload;
        }
        try {
            return new String(Base64.getDecoder().decode(rawPayload.trim()), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ignored) {
            return rawPayload;
        }
    }

    static void appendOsc99ChunkToDraft(
            StringBuilder targetText,
            StringBuilder pendingB64,
            String rawPayload,
            boolean base64Encoded,
            boolean finalChunk,
            int maxOscChars
    ) {
        if (!base64Encoded) {
            int room = Math.max(0, maxOscChars - targetText.length());
            if (room > 0 && !rawPayload.isEmpty()) {
                targetText.append(rawPayload, 0, Math.min(rawPayload.length(), room));
            }
            return;
        }
        String trimmed = rawPayload.trim();
        if (pendingB64.length() == 0 && !trimmed.isEmpty()) {
            try {
                String decoded = new String(Base64.getDecoder().decode(trimmed), StandardCharsets.UTF_8);
                int room = Math.max(0, maxOscChars - targetText.length());
                if (room > 0) {
                    targetText.append(decoded, 0, Math.min(decoded.length(), room));
                }
                return;
            } catch (IllegalArgumentException ignored) {
                // Fall through to stream-split Base64 assembly across d=0 chunks
            }
        }
        if (!trimmed.isEmpty() && pendingB64.length() < maxOscChars * 2) {
            int room = (maxOscChars * 2) - pendingB64.length();
            pendingB64.append(trimmed, 0, Math.min(trimmed.length(), room));
        }
        int fullQuadsLen = (pendingB64.length() / 4) * 4;
        if (finalChunk && pendingB64.length() > 0) {
            try {
                String decoded = new String(Base64.getDecoder().decode(pendingB64.toString()), StandardCharsets.UTF_8);
                pendingB64.setLength(0);
                int room = Math.max(0, maxOscChars - targetText.length());
                if (room > 0) {
                    targetText.append(decoded, 0, Math.min(decoded.length(), room));
                }
                return;
            } catch (IllegalArgumentException ignored) {
                pendingB64.setLength(0);
            }
        } else if (fullQuadsLen > 0 && pendingB64.indexOf("=") < 0) {
            String quadSlice = pendingB64.substring(0, fullQuadsLen);
            try {
                String decoded = new String(Base64.getDecoder().decode(quadSlice), StandardCharsets.UTF_8);
                pendingB64.delete(0, fullQuadsLen);
                int room = Math.max(0, maxOscChars - targetText.length());
                if (room > 0) {
                    targetText.append(decoded, 0, Math.min(decoded.length(), room));
                }
            } catch (IllegalArgumentException ignored) {
                // Wait for final chunk
            }
        }
    }

    static boolean isRegionalIndicator(int cp) {
        return cp >= 0x1F1E6 && cp <= 0x1F1FF;
    }

    static boolean isSkinToneModifier(int cp) {
        return cp >= 0x1F3FB && cp <= 0x1F3FF;
    }

    static boolean isEmojiCapableBase(int cp) {
        return (cp >= 0x2600 && cp <= 0x27BF)
                || cp == 0x2B50
                || (cp >= 0x1F1E6 && cp <= 0x1FAFF);
    }

    static boolean isEmojiModifierBase(int cp) {
        return cp == 0x261D
                || cp == 0x26F9
                || (cp >= 0x270A && cp <= 0x270D)
                || cp == 0x1F385
                || (cp >= 0x1F3C2 && cp <= 0x1F3C4)
                || cp == 0x1F3C7
                || (cp >= 0x1F3CA && cp <= 0x1F3CC)
                || (cp >= 0x1F442 && cp <= 0x1F443)
                || (cp >= 0x1F446 && cp <= 0x1F450)
                || (cp >= 0x1F466 && cp <= 0x1F478)
                || cp == 0x1F47C
                || (cp >= 0x1F481 && cp <= 0x1F483)
                || (cp >= 0x1F485 && cp <= 0x1F487)
                || cp == 0x1F4AA
                || (cp >= 0x1F574 && cp <= 0x1F575)
                || cp == 0x1F57A
                || cp == 0x1F590
                || (cp >= 0x1F595 && cp <= 0x1F596)
                || (cp >= 0x1F645 && cp <= 0x1F647)
                || (cp >= 0x1F64B && cp <= 0x1F64F)
                || cp == 0x1F6A3
                || (cp >= 0x1F6B4 && cp <= 0x1F6B6)
                || cp == 0x1F6C0
                || cp == 0x1F6CC
                || cp == 0x1F90C
                || cp == 0x1F90F
                || (cp >= 0x1F918 && cp <= 0x1F91F)
                || cp == 0x1F926
                || (cp >= 0x1F930 && cp <= 0x1F939)
                || (cp >= 0x1F93C && cp <= 0x1F93E)
                || cp == 0x1F977
                || (cp >= 0x1F9B5 && cp <= 0x1F9B6)
                || (cp >= 0x1F9B8 && cp <= 0x1F9B9)
                || cp == 0x1F9BB
                || (cp >= 0x1F9CD && cp <= 0x1F9CF)
                || (cp >= 0x1F9D1 && cp <= 0x1F9DD)
                || (cp >= 0x1FAF0 && cp <= 0x1FAF8);
    }

    static boolean isZwjJoinableEmoji(int cp) {
        return isEmojiCapableBase(cp) || isVs16EmojiWidenable(cp);
    }

    static boolean isCursiveScriptJoinable(int cp) {
        return (cp >= 0x0600 && cp <= 0x08FF) || (cp >= 0x0900 && cp <= 0x0DFF);
    }

    static boolean isVs16EmojiWidenable(int cp) {
        return cp == 0x00A9 || cp == 0x00AE
                || cp == 0x203C || cp == 0x2049
                || cp == 0x2122 || cp == 0x2139
                || (cp >= 0x2194 && cp <= 0x21AA)
                || (cp >= 0x231A && cp <= 0x27BF)
                || (cp >= 0x2934 && cp <= 0x2935)
                || (cp >= 0x2B05 && cp <= 0x2B55)
                || cp == 0x3030 || cp == 0x303D
                || cp == 0x3297 || cp == 0x3299
                || (cp >= 0x1F000 && cp <= 0x1FAFF);
    }

    /**
     * Maps a terminal cell column ({@code targetCol}) onto a UTF-16 grapheme cluster span in {@code s},
     * pairing Regional Indicator flags into single 2-column clusters and gating ZWJ widening on
     * emoji-capable codepoints identically to {@link AnsiTerminalBuffer}.
     */
    static AnsiTerminalBuffer.CursorClusterHit resolveCursorCluster(CharSequence s, int targetCol) {
        int len = s.length();
        int col = 0;
        int i = 0;
        while (i < len) {
            int clusterStart = i;
            int cp = Character.codePointAt(s, i);
            i += Character.charCount(cp);
            int w = Math.max(1, wcwidth(cp));
            boolean unpairedRegional = isRegionalIndicator(cp);
            boolean emojiCapable = isZwjJoinableEmoji(cp);
            boolean modifierBase = isEmojiModifierBase(cp);
            while (i < len) {
                int nextCp = Character.codePointAt(s, i);
                if (unpairedRegional && isRegionalIndicator(nextCp)) {
                    i += Character.charCount(nextCp);
                    unpairedRegional = false;
                    modifierBase = false;
                    w = 2;
                    continue;
                }
                if (nextCp == 0x200D) {
                    i += Character.charCount(nextCp);
                    if (emojiCapable && i < len) {
                        int joined = Character.codePointAt(s, i);
                        if (isZwjJoinableEmoji(joined)) {
                            i += Character.charCount(joined);
                            modifierBase = isEmojiModifierBase(joined);
                            w = 2;
                            continue;
                        }
                    }
                    break;
                }
                if (nextCp == 0xFE0F) {
                    i += Character.charCount(nextCp);
                    if (emojiCapable || isVs16EmojiWidenable(cp)) {
                        emojiCapable = true;
                        w = 2;
                    }
                    continue;
                }
                if (isSkinToneModifier(nextCp)) {
                    if (modifierBase) {
                        i += Character.charCount(nextCp);
                        modifierBase = false;
                        emojiCapable = true;
                        w = 2;
                        continue;
                    }
                    break;
                }
                if (wcwidth(nextCp) == 0) {
                    i += Character.charCount(nextCp);
                    continue;
                }
                break;
            }
            if (targetCol >= col && targetCol < col + w) {
                return new AnsiTerminalBuffer.CursorClusterHit(clusterStart, i, 0);
            }
            col += w;
        }
        return new AnsiTerminalBuffer.CursorClusterHit(-1, -1, Math.max(0, targetCol - col));
    }

    /**
     * Fast zero-dependency POSIX/xterm terminal column width ({@code 0}, {@code 1}, or {@code 2}).
     */
    static int wcwidth(int cp) {
        if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) {
            return 0;
        }
        // Fast ASCII path (0x20..0x7E)
        if (cp < 0x7F) {
            return 1;
        }
        if (cp == 0x00AD) { // Soft hyphen occupies 1 cell in VT100/wcwidth
            return 1;
        }
        // Zero-width joiner, variation selectors, Hangul Jungseong/Jongseong conjoining Jamo, combining/format marks
        if ((cp >= 0x1160 && cp <= 0x11FF)
                || (cp >= 0x200B && cp <= 0x200F)
                || (cp >= 0xFE00 && cp <= 0xFE0F)
                || cp == 0xFEFF
                || (cp >= 0xE0100 && cp <= 0xE01EF)) {
            return 0;
        }
        int charType = Character.getType(cp);
        if (charType == Character.NON_SPACING_MARK
                || charType == Character.ENCLOSING_MARK
                || charType == Character.FORMAT) {
            return 0;
        }
        if (isWideCodePoint(cp)) {
            return 2;
        }
        return 1;
    }

    private static boolean isWideCodePoint(int cp) {
        if (cp < 0x1100) {
            return false;
        }
        if (cp <= 0x115F) {
            return true; // Hangul Choseong Jamo
        }
        if (cp < 0x231A) {
            return false;
        }
        if (cp <= 0x2BEF) {
            return cp == 0x231A || cp == 0x231B
                    || cp == 0x2329 || cp == 0x232A
                    || (cp >= 0x23E9 && cp <= 0x23EC)
                    || cp == 0x23F0 || cp == 0x23F3
                    || cp == 0x25FD || cp == 0x25FE
                    || cp == 0x2614 || cp == 0x2615
                    || (cp >= 0x2648 && cp <= 0x2653)
                    || cp == 0x267F || cp == 0x2693 || cp == 0x26A1
                    || cp == 0x26AA || cp == 0x26AB
                    || cp == 0x26BD || cp == 0x26BE
                    || cp == 0x26C4 || cp == 0x26C5
                    || cp == 0x26CE || cp == 0x26D4 || cp == 0x26EA
                    || cp == 0x26F2 || cp == 0x26F3 || cp == 0x26F5
                    || cp == 0x26FA || cp == 0x26FD
                    || cp == 0x2705 || cp == 0x270A || cp == 0x270B
                    || cp == 0x2728 || cp == 0x274C || cp == 0x274E
                    || (cp >= 0x2753 && cp <= 0x2755) || cp == 0x2757
                    || (cp >= 0x2795 && cp <= 0x2797)
                    || cp == 0x27B0 || cp == 0x27BF
                    || cp == 0x2B1B || cp == 0x2B1C || cp == 0x2B50 || cp == 0x2B55;
        }
        return (cp >= 0x2E80 && cp <= 0x303E)
                || (cp >= 0x3040 && cp <= 0x33FF)
                || (cp >= 0x3400 && cp <= 0x4DBF)
                || (cp >= 0x4E00 && cp <= 0xA4CF)
                || (cp >= 0xA960 && cp <= 0xA97C)
                || (cp >= 0xAC00 && cp <= 0xD7A3)
                || (cp >= 0xF900 && cp <= 0xFAFF)
                || (cp >= 0xFE10 && cp <= 0xFE19)
                || (cp >= 0xFE30 && cp <= 0xFE6F)
                || (cp >= 0xFF01 && cp <= 0xFF60)
                || (cp >= 0xFFE0 && cp <= 0xFFE6)
                || (cp >= 0x16FE0 && cp <= 0x16FE4)
                || (cp >= 0x16FF0 && cp <= 0x16FF1)
                || (cp >= 0x17000 && cp <= 0x187F7)
                || (cp >= 0x18800 && cp <= 0x18CD5)
                || (cp >= 0x18D00 && cp <= 0x18D08)
                || (cp >= 0x1AFF0 && cp <= 0x1B2FB)
                || cp == 0x1F004 || cp == 0x1F0CF || cp == 0x1F18E
                || (cp >= 0x1F191 && cp <= 0x1F19A)
                || (cp >= 0x1F1E6 && cp <= 0x1F265)
                || (cp >= 0x1F300 && cp <= 0x1F64F)
                || (cp >= 0x1F680 && cp <= 0x1F6FF)
                || (cp >= 0x1F7E0 && cp <= 0x1F7EB) || cp == 0x1F7F0
                || (cp >= 0x1F900 && cp <= 0x1F9FF)
                || (cp >= 0x1FA70 && cp <= 0x1FAFF)
                || (cp >= 0x20000 && cp <= 0x2FFFD)
                || (cp >= 0x30000 && cp <= 0x3FFFD);
    }

    static int parseSingleParam(String params, int defaultValue) {
        if (params == null || params.isEmpty()) {
            return defaultValue;
        }
        int semi = params.indexOf(';');
        String first = semi >= 0 ? params.substring(0, semi) : params;
        return parseNonNegativeInt(first, defaultValue);
    }

    static int parseNonNegativeInt(String token, int defaultValue) {
        if (token == null || token.isEmpty()) {
            return defaultValue;
        }
        int acc = 0;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c < '0' || c > '9') {
                return defaultValue;
            }
            acc = Math.min(1_000_000, acc * 10 + (c - '0'));
        }
        return acc;
    }

    static int clampRange(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    static int[] buildXterm256Palette() {
        int[] palette = new int[256];
        palette[0] = 0xFF000000;
        palette[1] = 0xFFCD0000;
        palette[2] = 0xFF00CD00;
        palette[3] = 0xFFCDCD00;
        palette[4] = 0xFF0000EE;
        palette[5] = 0xFFCD00CD;
        palette[6] = 0xFF00CDCD;
        palette[7] = 0xFFE5E5E5;
        palette[8] = 0xFF7F7F7F;
        palette[9] = 0xFFFF0000;
        palette[10] = 0xFF00FF00;
        palette[11] = 0xFFFFFF00;
        palette[12] = 0xFF5C5CFF;
        palette[13] = 0xFFFF00FF;
        palette[14] = 0xFF00FFFF;
        palette[15] = 0xFFFFFFFF;
        int[] steps = {0, 95, 135, 175, 215, 255};
        for (int i = 0; i < 216; i++) {
            int r = steps[i / 36];
            int g = steps[(i / 6) % 6];
            int b = steps[i % 6];
            palette[16 + i] = 0xFF000000 | (r << 16) | (g << 8) | b;
        }
        for (int i = 0; i < 24; i++) {
            int gray = 8 + i * 10;
            palette[232 + i] = 0xFF000000 | (gray << 16) | (gray << 8) | gray;
        }
        return palette;
    }
}
