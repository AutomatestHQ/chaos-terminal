package io.shafthq.chaosterm.core;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Passive viewport scanner for unauthenticated OpenCode listeners and public share URLs.
 * Zero network I/O; matches only text already present in the PTY stream.
 */
public final class TerminalSecurityWarningDetector {

    public enum WarningKind {
        NONE,
        UNAUTH_OPENCODE_LISTENER,
        PUBLIC_SHARE_URL
    }

    public record Warning(WarningKind kind, String detail) {
        public static final Warning NONE = new Warning(WarningKind.NONE, "");
    }

    private static final Pattern OPENCODE_SERVE = Pattern.compile(
            "(?i)\\bopencode\\s+(?:serve|web)\\b");
    private static final Pattern BIND_ALL = Pattern.compile(
            "(?i)(?:0\\.0\\.0\\.0|\\[::\\]|::):\\d{2,5}");
    private static final Pattern MDNS = Pattern.compile(
            "(?i)(?:--mdns\\b|\\bopencode\\.local\\b)");
    private static final Pattern NO_PASSWORD = Pattern.compile(
            "(?i)OPENCODE_SERVER_PASSWORD\\s+is\\s+not\\s+set");
    private static final Pattern SHARE_URL = Pattern.compile(
            "https://opencode\\.ai/s/[A-Za-z0-9_-]+");
    private static final Pattern LOCALHOST_DEV = Pattern.compile(
            "(?i)(?:127\\.0\\.0\\.1|localhost):\\d{2,5}");

    private TerminalSecurityWarningDetector() {}

    public static Warning scan(String viewportText) {
        if (viewportText == null || viewportText.isEmpty()) {
            return Warning.NONE;
        }
        if (SHARE_URL.matcher(viewportText).find()) {
            return new Warning(WarningKind.PUBLIC_SHARE_URL, "Public OpenCode share link");
        }
        boolean serve = OPENCODE_SERVE.matcher(viewportText).find();
        boolean exposed = BIND_ALL.matcher(viewportText).find() || MDNS.matcher(viewportText).find();
        boolean unauth = NO_PASSWORD.matcher(viewportText).find();
        if (serve && (exposed || unauth)) {
            if (LOCALHOST_DEV.matcher(viewportText).find() && !exposed && !unauth) {
                return Warning.NONE;
            }
            return new Warning(WarningKind.UNAUTH_OPENCODE_LISTENER, "Unauthenticated OpenCode listener");
        }
        if (unauth && (serve || exposed)) {
            return new Warning(WarningKind.UNAUTH_OPENCODE_LISTENER, "Unauthenticated OpenCode listener");
        }
        return Warning.NONE;
    }

    public static String pillLabel(Warning warning) {
        if (warning == null || warning.kind() == WarningKind.NONE) {
            return "";
        }
        return switch (warning.kind()) {
            case PUBLIC_SHARE_URL -> "Security Alert: public share link detected";
            case UNAUTH_OPENCODE_LISTENER -> "Security Alert: Unauthenticated OpenCode listener / public share link detected";
            case NONE -> "";
        };
    }

    public static boolean isLocalhostOnly(String text) {
        if (text == null) {
            return false;
        }
        String low = text.toLowerCase(Locale.ROOT);
        return (low.contains("127.0.0.1") || low.contains("localhost"))
                && !BIND_ALL.matcher(text).find()
                && !MDNS.matcher(text).find();
    }
}
