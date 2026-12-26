package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Secret-scrubbed PTY cast to Remotion terminal-simulator exporter with
 * step-function scroll timelines, frame-modulo cursor blink, <= 48 KiB UTF-8
 * frame cap, and Caliber v2.0 dual-theme tokens (0% #005596).
 *
 * <p>Note: each {@link TerminalFrame} retains a cumulative prefix capped at
 * {@value #MAX_FRAME_UTF8_BYTES} bytes; callers exporting tens of thousands of beats
 * should paginate casts to bound heap retention.
 */
public final class RemotionTerminalSceneExporter {

    public static final int MAX_FRAME_UTF8_BYTES = 48 * 1024;

    public static final ThemeTokens CALIBER_DARK = new ThemeTokens(
            "#0F172A", "#162033", "#526378", "#E2E8F0", "#C4162A"
    );
    public static final ThemeTokens CALIBER_LIGHT = new ThemeTokens(
            "#F2F7FC", "#FFFFFF", "#CBD5E1", "#181D27", "#00335C"
    );

    public record ThemeTokens(
            String canvasBg,
            String surfaceBg,
            String borderColor,
            String textColor,
            String accentColor
    ) {}

    public record PtyBeat(int startFrame, int durationFrames, String command, String output) {
        public PtyBeat {
            Objects.requireNonNull(command, "command");
            Objects.requireNonNull(output, "output");
            if (startFrame < 0 || durationFrames <= 0) {
                throw new IllegalArgumentException("Invalid beat timing");
            }
        }
    }

    public record TerminalFrame(
            int frame,
            int translateY,
            boolean cursorVisible,
            String text,
            int utf8Bytes
    ) {}

    public record TerminalSceneExport(
            int fps,
            int lineHeightPx,
            ThemeTokens theme,
            List<TerminalFrame> frames
    ) {
        public TerminalSceneExport {
            frames = List.copyOf(frames);
        }
    }

    private record TruncateResult(String text, int utf8Bytes, boolean truncated) {}

    public TerminalSceneExport export(
            List<PtyBeat> beats,
            int fps,
            int lineHeightPx,
            int visibleLines,
            boolean darkMode
    ) {
        Objects.requireNonNull(beats, "beats");
        if (fps <= 0 || lineHeightPx <= 0 || visibleLines <= 0) {
            throw new IllegalArgumentException("fps, lineHeightPx, and visibleLines must be positive");
        }
        ThemeTokens theme = darkMode ? CALIBER_DARK : CALIBER_LIGHT;
        List<TerminalFrame> frames = new ArrayList<>(beats.size());
        StringBuilder buffer = new StringBuilder();
        int bufferUtf8Bytes = 0;
        boolean bufferFull = false;
        String cachedCapped = "";
        int cachedCappedBytes = 0;
        int lineCount = 0;

        for (PtyBeat beat : beats) {
            Objects.requireNonNull(beat, "beat");
            String cmd = scrubSecrets(beat.command());
            String out = scrubSecrets(beat.output());
            String chunk = "$ " + cmd + (out.isEmpty() ? "" : "\n" + out) + "\n";
            lineCount += countLines(chunk);

            // Once the prefix truncates at MAX_FRAME_UTF8_BYTES, subsequent text cannot enter any frame.
            if (!bufferFull) {
                TruncateResult trunc = truncateUtf8SafeResult(chunk, MAX_FRAME_UTF8_BYTES - bufferUtf8Bytes);
                buffer.append(trunc.text());
                bufferUtf8Bytes += trunc.utf8Bytes();
                cachedCapped = buffer.toString();
                cachedCappedBytes = bufferUtf8Bytes;
                if (trunc.truncated()) {
                    bufferFull = true;
                }
            }

            int overflowLines = Math.max(0, lineCount - visibleLines);
            long rawShift = -((long) overflowLines * (long) lineHeightPx);
            int translateY = (int) Math.max(Integer.MIN_VALUE, Math.min(0L, rawShift));
            boolean cursorVisible = isCursorVisible(beat.startFrame(), fps);
            frames.add(new TerminalFrame(beat.startFrame(), translateY, cursorVisible, cachedCapped, cachedCappedBytes));
        }

        return new TerminalSceneExport(fps, lineHeightPx, theme, frames);
    }

    public static boolean isCursorVisible(int frame, int fps) {
        if (frame < 0 || fps <= 0) {
            throw new IllegalArgumentException("frame must be >= 0 and fps must be > 0");
        }
        int halfSecondFrames = Math.max(1, fps / 2);
        return (frame / halfSecondFrames) % 2 == 0;
    }

    /** Linear-time scrubber reusing shared token/PEM/JWT/header redaction plus env-secret assignments. */
    public static String scrubSecrets(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        String s = ForgeUndoDiffAndSwarmInspector.scrubSecretsWithTags(
                input, "[REDACTED_JWT]", "[REDACTED_GH_TOKEN]", "[REDACTED]");
        return scrubEnvSecretAssignmentsLinear(s);
    }

    private static String scrubEnvSecretAssignmentsLinear(String input) {
        if (input.indexOf('=') < 0 && input.indexOf(':') < 0) {
            return input;
        }
        int n = input.length();
        StringBuilder out = new StringBuilder(n);
        boolean atWordBoundary = true;
        int i = 0;
        while (i < n) {
            int leadAnsiEnd = skipAnsiCsi(input, i, n);
            if (leadAnsiEnd > i) {
                out.append(input, i, leadAnsiEnd);
                i = leadAnsiEnd;
                continue;
            }
            if (atWordBoundary && isEnvKeyStart(input.charAt(i))) {
                int keyEnd = i;
                StringBuilder cleanKey = new StringBuilder();
                while (keyEnd < n) {
                    int ansiEnd = skipAnsiCsi(input, keyEnd, n);
                    if (ansiEnd > keyEnd) {
                        keyEnd = ansiEnd;
                        continue;
                    }
                    char ch = input.charAt(keyEnd);
                    if (isEnvKeyChar(ch)) {
                        cleanKey.append(ch);
                        keyEnd++;
                    } else {
                        break;
                    }
                }
                int sep = skipHorizontalWs(input, keyEnd, n);
                String keyUpper = cleanKey.toString().toUpperCase(Locale.ROOT);
                if ("COOKIE".equals(keyUpper) && sep < n && input.charAt(sep) == ':') {
                    int valStart = skipWsAndAnsi(input, sep + 1, n);
                    if (valStart < n) {
                        char stopQuote = (i > 0 && (input.charAt(i - 1) == '\'' || input.charAt(i - 1) == '"'))
                                ? input.charAt(i - 1) : 0;
                        int valEnd = valStart;
                        while (valEnd < n) {
                            char vc = input.charAt(valEnd);
                            if (vc == '\n' || vc == '\r' || (stopQuote != 0 && vc == stopQuote)) {
                                break;
                            }
                            valEnd++;
                        }
                        if (valEnd > valStart) {
                            out.append(input, i, valStart).append("[REDACTED]");
                            atWordBoundary = true;
                            i = valEnd;
                            continue;
                        }
                    }
                }
                if (cleanKey.length() > 0 && sep < n && input.charAt(sep) == '=' && isSensitiveEnvKey(keyUpper)) {
                    int valStart = skipWsAndAnsi(input, sep + 1, n);
                    if ("AUTHORIZATION".equals(keyUpper)) {
                        int schemeEnd = skipAuthScheme(input, valStart, n);
                        if (schemeEnd > valStart) {
                            valStart = schemeEnd;
                        }
                    }
                    if (valStart < n) {
                        int qMode = detectQuoteMode(input, valStart, n);
                        if (qMode != 0) {
                            int qLen = quoteTokenLen(qMode);
                            int valEnd = scanQuotedValue(input, valStart + qLen, n, qMode);
                            out.append(input, i, valStart + qLen).append("[REDACTED]");
                            if (endsWithQuoteToken(input, valStart + qLen, valEnd, qMode)) {
                                out.append(input, valEnd - qLen, valEnd);
                            }
                            atWordBoundary = true;
                            i = valEnd;
                            continue;
                        }
                        if (!isUnquotedStop(input.charAt(valStart))) {
                            int valEnd = valStart;
                            while (valEnd < n && !isUnquotedStop(input.charAt(valEnd))) {
                                valEnd++;
                            }
                            if (valEnd > valStart) {
                                out.append(input, i, valStart).append("[REDACTED]");
                                atWordBoundary = true;
                                i = valEnd;
                                continue;
                            }
                        }
                    }
                }
            }
            char c = input.charAt(i);
            out.append(c);
            atWordBoundary = !isEnvKeyChar(c);
            i++;
        }
        return out.toString();
    }

    private static int skipWsAndAnsi(String s, int p, int n) {
        while (p < n) {
            char c = s.charAt(p);
            if (c == ' ' || c == '\t') {
                p++;
                continue;
            }
            int ansiEnd = skipAnsiCsi(s, p, n);
            if (ansiEnd > p) {
                p = ansiEnd;
                continue;
            }
            break;
        }
        return p;
    }

    private static int skipAuthScheme(String s, int p, int n) {
        int schemeLen = 0;
        if (s.regionMatches(true, p, "bearer", 0, 6)) {
            schemeLen = 6;
        } else if (s.regionMatches(true, p, "basic", 0, 5)) {
            schemeLen = 5;
        }
        if (schemeLen == 0) {
            return p;
        }
        int after = skipWsAndAnsi(s, p + schemeLen, n);
        return after > p + schemeLen ? after : p;
    }

    /** 0 = unquoted, 1 = ", 2 = ', 3 = \", 4 = \'. */
    private static int detectQuoteMode(String s, int p, int n) {
        if (p >= n) {
            return 0;
        }
        char c = s.charAt(p);
        if (c == '"') {
            return 1;
        }
        if (c == '\'') {
            return 2;
        }
        if (c == '\\' && p + 1 < n) {
            char next = s.charAt(p + 1);
            if (next == '"') {
                return 3;
            }
            if (next == '\'') {
                return 4;
            }
        }
        return 0;
    }

    private static int quoteTokenLen(int qMode) {
        return qMode <= 2 ? 1 : 2;
    }

    private static int scanQuotedValue(String s, int p, int n, int qMode) {
        while (p < n) {
            char c = s.charAt(p);
            if (qMode == 1) {
                if (c == '\\' && p + 1 < n) {
                    p += 2;
                    continue;
                }
                if (c == '"') {
                    return p + 1;
                }
            } else if (qMode == 2) {
                if (c == '\'') {
                    return p + 1;
                }
            } else if (qMode == 3) {
                if (c == '\\' && p + 1 < n) {
                    char next = s.charAt(p + 1);
                    if (next == '"') {
                        return p + 2;
                    }
                    if (next == '\\') {
                        p += 2;
                        continue;
                    }
                }
            } else if (qMode == 4) {
                if (c == '\\' && p + 1 < n && s.charAt(p + 1) == '\'') {
                    return p + 2;
                }
            }
            p++;
        }
        return n;
    }

    private static boolean endsWithQuoteToken(String s, int contentStart, int valEnd, int qMode) {
        int qLen = quoteTokenLen(qMode);
        if (valEnd - contentStart < qLen) {
            return false;
        }
        return switch (qMode) {
            case 1 -> s.charAt(valEnd - 1) == '"';
            case 2 -> s.charAt(valEnd - 1) == '\'';
            case 3 -> s.charAt(valEnd - 2) == '\\' && s.charAt(valEnd - 1) == '"';
            case 4 -> s.charAt(valEnd - 2) == '\\' && s.charAt(valEnd - 1) == '\'';
            default -> false;
        };
    }

    private static int skipAnsiCsi(String s, int p, int n) {
        if (p + 2 < n && s.charAt(p) == '\u001B' && s.charAt(p + 1) == '[') {
            int k = p + 2;
            while (k < n) {
                char c = s.charAt(k);
                if (c >= 0x40 && c <= 0x7E) {
                    return k + 1;
                }
                if (c < 0x20 || c > 0x3F) {
                    break;
                }
                k++;
            }
        }
        return p;
    }

    private static int skipHorizontalWs(String s, int p, int n) {
        while (p < n && (s.charAt(p) == ' ' || s.charAt(p) == '\t')) {
            p++;
        }
        return p;
    }

    private static boolean isUnquotedStop(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r'
                || c == ';' || c == '&' || c == '|'
                || c == '"' || c == '\'' || c == ')' || c == '`' || c == '\u001B';
    }

    private static boolean isEnvKeyStart(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
    }

    private static boolean isEnvKeyChar(char c) {
        return isEnvKeyStart(c) || (c >= '0' && c <= '9');
    }

    private static boolean isSensitiveEnvKey(String keyUpper) {
        return keyUpper.contains("SECRET")
                || keyUpper.contains("TOKEN")
                || keyUpper.contains("PASSWORD")
                || keyUpper.contains("PASSWD")
                || keyUpper.contains("API_KEY")
                || keyUpper.contains("APIKEY")
                || keyUpper.contains("AUTHORIZATION")
                || keyUpper.contains("COOKIE")
                || keyUpper.contains("CREDENTIAL")
                || keyUpper.equals("KEY")
                || keyUpper.endsWith("_KEY");
    }

    public static String truncateUtf8Safe(String input, int maxBytes) {
        return truncateUtf8SafeResult(input, maxBytes).text();
    }

    private static TruncateResult truncateUtf8SafeResult(String input, int maxBytes) {
        if (input == null || input.isEmpty() || maxBytes <= 0) {
            return new TruncateResult("", 0, input != null && !input.isEmpty());
        }
        StringBuilder out = new StringBuilder(Math.min(input.length(), maxBytes));
        int used = 0;
        int idx = 0;
        int n = input.length();
        while (idx < n) {
            int cp = input.codePointAt(idx);
            int charCount = Character.charCount(cp);
            if (cp <= 0xFFFF && Character.isSurrogate((char) cp)) {
                idx += charCount;
                continue;
            }
            int chBytes = utf8ByteLength(cp);
            if (used + chBytes > maxBytes) {
                return new TruncateResult(out.toString(), used, true);
            }
            out.appendCodePoint(cp);
            used += chBytes;
            idx += charCount;
        }
        return new TruncateResult(out.toString(), used, false);
    }

    private static int utf8ByteLength(int codePoint) {
        if (codePoint <= 0x7F) {
            return 1;
        }
        if (codePoint <= 0x7FF) {
            return 2;
        }
        if (codePoint <= 0xFFFF) {
            return 3;
        }
        return 4;
    }

    private static int countLines(String s) {
        int lines = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == '\n') {
                lines++;
            }
        }
        return lines;
    }
}
