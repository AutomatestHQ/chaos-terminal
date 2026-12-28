package io.shafthq.chaosterm.core;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Paste anti-exfil guard for {@code @}-import agents (Codex CLI and similar). Neutralizes
 * path-traversal and absolute {@code @path} tokens in pasted text while leaving Java annotations
 * such as {@code @Test} intact.
 */
public final class PasteSanitizer {

    private static final Pattern AT_TOKEN = Pattern.compile("@([^\\s]+)");

    private PasteSanitizer() {}

    public static boolean isAtImportAgent(TerminalAgentStateDetector.AgentKind kind) {
        return kind == TerminalAgentStateDetector.AgentKind.CLI_AGENT
                || kind == TerminalAgentStateDetector.AgentKind.CODEX;
    }

    /**
     * Escapes suspicious {@code @/}, {@code @~/}, and {@code @..} path tokens by inserting a
     * zero-width-safe space after {@code @} so the agent does not treat them as file imports.
     */
    public static String neutralizeAtPathTokens(String raw) {
        if (raw == null || raw.isEmpty()) {
            return raw == null ? "" : raw;
        }
        Matcher m = AT_TOKEN.matcher(raw);
        StringBuilder sb = new StringBuilder(raw.length() + 8);
        int last = 0;
        while (m.find()) {
            String token = m.group(1);
            sb.append(raw, last, m.start());
            if (isSuspiciousAtPath(token)) {
                sb.append("@ ").append(token);
            } else {
                sb.append(m.group());
            }
            last = m.end();
        }
        sb.append(raw, last, raw.length());
        return sb.toString();
    }

    static boolean isSuspiciousAtPath(String token) {
        if (token == null || token.isEmpty()) {
            return false;
        }
        if (token.startsWith("/") || token.startsWith("~/") || token.startsWith("./") || token.startsWith("../")) {
            return true;
        }
        return token.contains("..") || token.contains("/.") || token.startsWith(".env");
    }

    /**
     * GHSA-4hwh-wx3w-3fqg: CR, LF, and other C0 controls all require the same paste confirmation.
     * Tab stays a normal paste character.
     */
    public static boolean requiresPasteConfirmation(CharSequence text) {
        if (text == null || text.length() == 0) {
            return false;
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\n' || c == '\r') {
                return true;
            }
            if (c < 0x20 && c != '\t') {
                return true;
            }
        }
        return false;
    }

    public static String sanitizeForAgent(String raw, TerminalAgentStateDetector.AgentKind kind) {
        String base = TerminalKeyEncoder.sanitizePastePayload(raw);
        if (isAtImportAgent(kind)) {
            return neutralizeAtPathTokens(base);
        }
        return base;
    }

    public static String encodePasteForAgent(
            CharSequence raw, boolean bracketedPasteActive, TerminalAgentStateDetector.AgentKind kind) {
        String sanitized = sanitizeForAgent(raw == null ? "" : raw.toString(), kind);
        return TerminalKeyEncoder.encodePaste(sanitized, bracketedPasteActive);
    }
}
