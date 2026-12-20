package io.shafthq.chaosterm.core;

import static io.shafthq.chaosterm.core.TerminalAgentPatterns.*;

/**
 * Pure package-private text sanitization, truncation, redaction, fingerprinting, and Kitty CSI-u
 * matching helpers extracted from {@link TerminalAgentStateDetector} with zero behavior change.
 */
final class TerminalAgentTextSanitizer {

    private TerminalAgentTextSanitizer() {
    }

    static boolean isSafeRawKeySequence(String wireValue) {
        return wireValue != null
                && !wireValue.isEmpty()
                && wireValue.length() <= 64
                && SAFE_RAW_KEY_SEQUENCE_PATTERN.matcher(wireValue).matches();
    }

    static String truncateCodePointSafe(String text, int maxChars, boolean withEllipsis) {
        if (text == null || maxChars <= 0) {
            return "";
        }
        if (text.length() <= maxChars) {
            return text;
        }
        int limit = (withEllipsis && maxChars > 1) ? (maxChars - 1) : maxChars;
        int end = limit;
        if (end > 0
                && end < text.length()
                && Character.isHighSurrogate(text.charAt(end - 1))
                && Character.isLowSurrogate(text.charAt(end))) {
            end--;
        }
        String head = text.substring(0, Math.max(0, end));
        return (withEllipsis && maxChars > 1) ? (head + "…") : head;
    }

    static String stripControlsPreservingText(String rawText, int maxChars) {
        if (rawText == null || rawText.isEmpty() || maxChars <= 0) {
            return "";
        }
        String stripped = stripAnsiSequences(rawText);
        StringBuilder sb = new StringBuilder(Math.min(stripped.length(), maxChars));
        for (int i = 0; i < stripped.length(); ) {
            int cp = stripped.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '\n' || cp == '\t') {
                sb.appendCodePoint(cp);
            } else if (cp == '\r') {
                continue;
            } else if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {
                continue;
            } else {
                sb.appendCodePoint(cp);
            }
        }
        return truncateCodePointSafe(sb.toString(), maxChars, true);
    }

    static String sanitizeAndRedact(String rawText, int maxChars) {
        if (rawText == null || rawText.isEmpty() || maxChars <= 0) {
            return "";
        }
        String clean = stripControlsPreservingText(rawText, Integer.MAX_VALUE);
        if (SECRET_PROMPT_REDACT_PATTERN.matcher(clean).find()
                || SECRET_PROMPT_REDACT_PATTERN.matcher(
                        BOX_DRAWING_STRIP.matcher(clean).replaceAll(" ")).find()) {
            return truncateCodePointSafe(
                    TerminalAgentStateDetector.REDACTED_AUTH_PROMPT_MSG, maxChars, true);
        }
        return truncateCodePointSafe(clean, maxChars, true);
    }

    static String redactSecretsIfPresent(String rawText) {
        if (rawText == null || rawText.isEmpty()) {
            return rawText;
        }
        return sanitizeAndRedact(rawText, Integer.MAX_VALUE);
    }

    static String sanitizeMultilineAlertMessage(String rawText) {
        if (rawText == null || rawText.isEmpty()) {
            return "";
        }
        String s = stripAnsiSequences(rawText);
        if (SECRET_PROMPT_REDACT_PATTERN.matcher(s).find()) {
            return "Authentication prompt waiting for input";
        }
        String[] rawLines = s.split("\\r?\\n");
        StringBuilder out = new StringBuilder(
                Math.min(s.length(), TerminalAgentStateDetector.MAX_FULL_QUESTION_CHARS));
        for (String rawLine : rawLines) {
            String line = BOX_DRAWING_STRIP.matcher(rawLine).replaceAll(" ");
            line = INLINE_TUI_CHROME_STRIP.matcher(line).replaceAll(" ");
            StringBuilder lb = new StringBuilder(line.length());
            boolean prevSpace = false;
            for (int i = 0; i < line.length(); ) {
                int cp = line.codePointAt(i);
                i += Character.charCount(cp);
                if (cp == '\t' || cp == ' ') {
                    if (!prevSpace && lb.length() > 0) {
                        lb.append(' ');
                        prevSpace = true;
                    }
                    continue;
                }
                if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {
                    continue;
                }
                lb.appendCodePoint(cp);
                prevSpace = false;
            }
            String cleaned = lb.toString().trim();
            while (!cleaned.isEmpty() && (cleaned.charAt(0) == '·' || cleaned.charAt(0) == '|')) {
                cleaned = cleaned.substring(1).trim();
            }
            while (!cleaned.isEmpty()
                    && (cleaned.charAt(cleaned.length() - 1) == '·'
                            || cleaned.charAt(cleaned.length() - 1) == '|')) {
                cleaned = cleaned.substring(0, cleaned.length() - 1).trim();
            }
            if (!cleaned.isEmpty()) {
                if (out.length() > 0) {
                    out.append('\n');
                }
                out.append(cleaned);
            }
        }
        String joined = out.toString().trim();
        if (joined.isEmpty()) {
            return "";
        }
        if (SECRET_PROMPT_REDACT_PATTERN.matcher(joined).find()) {
            return "Authentication prompt waiting for input";
        }
        if (joined.length() > TerminalAgentStateDetector.MAX_FULL_QUESTION_CHARS) {
            return truncateCodePointSafe(
                    joined, TerminalAgentStateDetector.MAX_FULL_QUESTION_CHARS, true);
        }
        return joined;
    }

    static String sanitizeAlertPreview(String rawLine) {
        if (rawLine == null || rawLine.isEmpty()) {
            return "";
        }
        String s = stripAnsiSequences(rawLine);
        s = BOX_DRAWING_STRIP.matcher(s).replaceAll(" ");
        s = INLINE_TUI_CHROME_STRIP.matcher(s).replaceAll(" ");

        StringBuilder sb = new StringBuilder(s.length());
        boolean prevSpace = false;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '\r' || cp == '\n' || cp == '\t' || cp == ' ') {
                if (!prevSpace && sb.length() > 0) {
                    sb.append(' ');
                    prevSpace = true;
                }
                continue;
            }
            if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {
                continue;
            }
            sb.appendCodePoint(cp);
            prevSpace = false;
        }
        String cleaned = sb.toString().trim();
        while (!cleaned.isEmpty() && (cleaned.charAt(0) == '·' || cleaned.charAt(0) == '|')) {
            cleaned = cleaned.substring(1).trim();
        }
        while (!cleaned.isEmpty()
                && (cleaned.charAt(cleaned.length() - 1) == '·'
                        || cleaned.charAt(cleaned.length() - 1) == '|')) {
            cleaned = cleaned.substring(0, cleaned.length() - 1).trim();
        }
        if (cleaned.isEmpty()) {
            return "";
        }
        if (SECRET_PROMPT_REDACT_PATTERN.matcher(cleaned).find()) {
            return "Authentication prompt waiting for input";
        }
        if (cleaned.length() > TerminalAgentStateDetector.MAX_ALERT_PREVIEW_CHARS) {
            return truncateCodePointSafe(
                    cleaned, TerminalAgentStateDetector.MAX_ALERT_PREVIEW_CHARS, true);
        }
        return cleaned;
    }

    static String normalizePromptFingerprint(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(text.length());
        boolean prevWs = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '❯' || c == '›') {
                continue;
            }
            if (Character.isWhitespace(c)) {
                if (!prevWs && sb.length() > 0) {
                    sb.append(' ');
                    prevWs = true;
                }
            } else if (Character.isDigit(c)) {
                sb.append('#');
                prevWs = false;
            } else {
                sb.append(Character.toLowerCase(c));
                prevWs = false;
            }
        }
        return sb.toString().trim();
    }

    static String stripInlineCodeAndDoubleQuotes(String line) {
        if (line == null || line.isEmpty()) {
            return "";
        }
        if (line.indexOf('`') < 0 && line.indexOf('"') < 0 && line.indexOf('\'') < 0) {
            return line;
        }
        return INLINE_CODE_OR_DOUBLE_QUOTED_SPAN.matcher(line).replaceAll(" ");
    }

    static boolean isBlankString(String s) {
        if (s == null || s.isEmpty()) {
            return true;
        }
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (!Character.isWhitespace(cp)) {
                return false;
            }
            i += Character.charCount(cp);
        }
        return true;
    }

    static boolean isKittyEscapeCsiU(byte[] b) {
        return matchesKittyCsiUCode(b, 0, "27");
    }

    static boolean isKittyEnterCsiU(byte[] b, int offset) {
        return matchesKittyCsiUCode(b, offset, "13");
    }

    static boolean matchesKittyCsiUCode(byte[] b, int offset, String codeDigits) {
        int codeLen = codeDigits.length();
        // Minimum: ESC [ <codeDigits> u
        if (b == null || b.length - offset < codeLen + 3) {
            return false;
        }
        if ((b[offset] & 0xFF) != 0x1B || (b[offset + 1] & 0xFF) != '[') {
            return false;
        }
        for (int i = 0; i < codeLen; i++) {
            if ((b[offset + 2 + i] & 0xFF) != codeDigits.charAt(i)) {
                return false;
            }
        }
        int idx = offset + 2 + codeLen;
        if (idx == b.length - 1 && (b[idx] & 0xFF) == 'u') {
            return true;
        }
        if ((b[idx] & 0xFF) != ';' && (b[idx] & 0xFF) != ':') {
            return false;
        }
        idx++;
        if (idx >= b.length - 1 || (b[b.length - 1] & 0xFF) != 'u') {
            return false;
        }
        for (int i = idx; i < b.length - 1; i++) {
            int c = b[i] & 0xFF;
            boolean ok = (c >= '0' && c <= '9') || c == ';' || c == ':';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    static String repeatAsciiSeq(String token, int count) {
        if (token == null || token.isEmpty() || count <= 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(token.length() * count);
        for (int i = 0; i < count; i++) {
            sb.append(token);
        }
        return sb.toString();
    }
}
