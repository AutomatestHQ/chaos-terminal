package io.shafthq.chaosterm.server;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure, stateless host shell resolution, POSIX/Windows PATH normalization, Windows pipe input
 * normalization, working directory lookup, dimension clamping, and POSIX signal parsing helpers
 * extracted from {@link PtySessionManager}.
 */
final class PtyHostSupport {

    private static final byte[] BRACKETED_PASTE_START = "\u001B[200~".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BRACKETED_PASTE_END = "\u001B[201~".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern WIN_ENV_VAR_PATTERN = Pattern.compile("%([A-Za-z0-9_(){}.-]+)%");

    private PtyHostSupport() {}

    static String resolveWindowsPowerShellExecutable() {
        String sysRoot = System.getenv("SystemRoot");
        if (sysRoot == null || sysRoot.isBlank()) {
            sysRoot = System.getenv("WINDIR");
        }
        if (sysRoot != null && !sysRoot.isBlank()) {
            Path winPs = Path.of(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
            if (Files.isRegularFile(winPs)) {
                return winPs.toString();
            }
        }
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null && !pathEnv.isBlank()) {
            String[] names = {"powershell.exe", "pwsh.exe", "powershell", "pwsh"};
            for (String dir : pathEnv.split(reQuotePathSep())) {
                if (dir == null || dir.isBlank()) {
                    continue;
                }
                for (String name : names) {
                    try {
                        Path candidate = Path.of(dir.trim(), name);
                        if (Files.isRegularFile(candidate)) {
                            return candidate.toString();
                        }
                    } catch (RuntimeException ignored) {
                    }
                }
            }
        }
        return null;
    }

    static String reQuotePathSep() {
        return File.pathSeparator.equals(";") ? ";" : ":";
    }

    static String ensureStandardPosixPath(String currentPath) {
        String base = (currentPath == null || currentPath.isBlank())
                ? "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
                : currentPath.trim();
        for (String stdDir : new String[]{
                "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"}) {
            boolean found = false;
            for (String part : base.split(":")) {
                if (stdDir.equals(part.trim())) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                base = base + ":" + stdDir;
            }
        }
        return base;
    }

    static List<String> resolveShellCommand(String requestedShell, boolean windowsMode) {
        if (windowsMode) {
            if (requestedShell == null || requestedShell.isBlank()) {
                return List.of("cmd.exe");
            }
            String trimmed = requestedShell.trim();
            if (trimmed.startsWith("/")) {
                return List.of("cmd.exe");
            }
            String low = trimmed.toLowerCase(Locale.ROOT);
            if ("bash".equals(low) || "bash.exe".equals(low) || isWindowsWslBashStubPath(trimmed)) {
                String gitBash = resolveWindowsGitBashExecutable(System.getenv("PATH"), System.getenv());
                if (gitBash != null) {
                    return List.of(gitBash);
                }
                return List.of("cmd.exe");
            }
            return List.of(trimmed);
        }
        if (requestedShell != null && !requestedShell.isBlank()) {
            String trimmed = requestedShell.trim();
            if (trimmed.endsWith("/bash") || "bash".equals(trimmed)) {
                String bashBin = resolveExecutablePosixBash(trimmed);
                if (bashBin != null) {
                    return List.of(bashBin, "--login", "-i");
                }
                return resolveFallbackPosixInteractiveShell();
            }
            if (!trimmed.startsWith("/") || Files.isExecutable(Path.of(trimmed))) {
                return List.of(trimmed);
            }
            return resolveFallbackPosixInteractiveShell();
        }
        String bashBin = resolveExecutablePosixBash("/bin/bash");
        if (bashBin != null) {
            return List.of(bashBin, "--login", "-i");
        }
        return resolveFallbackPosixInteractiveShell();
    }

    private static String resolveExecutablePosixBash(String preferred) {
        if (File.separatorChar == '\\') {
            return (preferred != null && preferred.startsWith("/")) ? preferred : "/bin/bash";
        }
        if (preferred != null && preferred.startsWith("/") && Files.isExecutable(Path.of(preferred))) {
            return preferred;
        }
        for (String cand : new String[]{"/bin/bash", "/usr/bin/bash", "/usr/local/bin/bash", "/opt/homebrew/bin/bash"}) {
            if (Files.isExecutable(Path.of(cand))) {
                return cand;
            }
        }
        return null;
    }

    private static List<String> resolveFallbackPosixInteractiveShell() {
        String envShell = System.getenv("SHELL");
        if (envShell != null && envShell.startsWith("/") && Files.isExecutable(Path.of(envShell.trim()))) {
            return List.of(envShell.trim(), "-i");
        }
        for (String cand : new String[]{"/bin/zsh", "/usr/bin/zsh", "/bin/sh", "/usr/bin/sh"}) {
            if (Files.isExecutable(Path.of(cand))) {
                return List.of(cand, "-i");
            }
        }
        return List.of("/bin/sh");
    }

    static boolean isWindowsWslBashStubPath(String candidatePath) {
        if (candidatePath == null || candidatePath.isBlank()) {
            return false;
        }
        String norm = candidatePath.trim().replace('/', '\\').toLowerCase(Locale.ROOT);
        return norm.endsWith("\\windows\\system32\\bash.exe")
                || norm.endsWith("\\windows\\syswow64\\bash.exe")
                || norm.endsWith("\\microsoft\\windowsapps\\bash.exe");
    }

    static String resolveWindowsGitBashExecutable(String pathEnv, Map<String, String> env) {
        if (pathEnv != null && !pathEnv.isBlank()) {
            String sep = pathEnv.contains(";") ? ";" : reQuotePathSep();
            for (String dir : pathEnv.split(Pattern.quote(sep))) {
                if (dir == null || dir.isBlank()) {
                    continue;
                }
                try {
                    Path cand = Path.of(dir.trim(), "bash.exe");
                    if (!isWindowsWslBashStubPath(cand.toString()) && Files.isRegularFile(cand)) {
                        return cand.toString();
                    }
                } catch (RuntimeException ignored) {
                }
            }
        }
        Map<String, String> safeEnv = (env == null) ? Map.of() : env;
        for (String envKey : new String[]{"ProgramFiles", "ProgramW6432", "LOCALAPPDATA"}) {
            String base = safeEnv.get(envKey);
            if (base == null || base.isBlank()) {
                continue;
            }
            String[][] rels = "LOCALAPPDATA".equals(envKey)
                    ? new String[][]{{"Programs", "Git", "bin", "bash.exe"}, {"Programs", "Git", "usr", "bin", "bash.exe"}}
                    : new String[][]{{"Git", "bin", "bash.exe"}, {"Git", "usr", "bin", "bash.exe"}};
            for (String[] rel : rels) {
                try {
                    Path p = Path.of(base.trim(), rel);
                    if (Files.isRegularFile(p)) {
                        return p.toString();
                    }
                } catch (RuntimeException ignored) {
                }
            }
        }
        return null;
    }

    static byte[] normalizeWindowsPipeInput(byte[] data) {
        if (data == null || data.length == 0) {
            return new byte[0];
        }
        byte[] stripped = stripSequence(stripSequence(data, BRACKETED_PASTE_START), BRACKETED_PASTE_END);
        byte[] out = new byte[stripped.length * 2];
        int pos = 0;
        for (int i = 0; i < stripped.length; i++) {
            byte b = stripped[i];
            if (b == '\r') {
                out[pos++] = '\r';
                if (i + 1 >= stripped.length || stripped[i + 1] != '\n') {
                    out[pos++] = '\n';
                }
            } else {
                out[pos++] = b;
            }
        }
        return Arrays.copyOf(out, pos);
    }

    private static byte[] stripSequence(byte[] data, byte[] seq) {
        if (data.length < seq.length) {
            return data;
        }
        byte[] out = new byte[data.length];
        int outLen = 0;
        int i = 0;
        while (i < data.length) {
            if (i + seq.length <= data.length && matchesAt(data, i, seq)) {
                i += seq.length;
            } else {
                out[outLen++] = data[i++];
            }
        }
        return (outLen == data.length) ? data : Arrays.copyOf(out, outLen);
    }

    private static boolean matchesAt(byte[] data, int offset, byte[] seq) {
        for (int j = 0; j < seq.length; j++) {
            if (data[offset + j] != seq[j]) {
                return false;
            }
        }
        return true;
    }

    static String mergeWindowsPathEntries(
            String machinePath, String userPath, String currentPath, Map<String, String> envVars) {
        Map<String, String> envLower = new LinkedHashMap<>();
        if (envVars != null) {
            for (Map.Entry<String, String> e : envVars.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    envLower.put(e.getKey().toLowerCase(Locale.ROOT), e.getValue());
                }
            }
        }
        Map<String, String> orderedByLower = new LinkedHashMap<>();
        for (String source : new String[]{machinePath, userPath, currentPath}) {
            if (source == null || source.isBlank()) {
                continue;
            }
            for (String rawEntry : source.split(";")) {
                String trimmed = rawEntry.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                String expanded = expandWindowsEnvVars(trimmed, envLower).trim();
                if (expanded.isEmpty()) {
                    continue;
                }
                String normKey = expanded.toLowerCase(Locale.ROOT);
                orderedByLower.putIfAbsent(normKey, expanded);
            }
        }
        return String.join(";", orderedByLower.values());
    }

    private static String expandWindowsEnvVars(String input, Map<String, String> envLower) {
        Matcher m = WIN_ENV_VAR_PATTERN.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        while (m.find()) {
            String key = m.group(1).toLowerCase(Locale.ROOT);
            String val = envLower.get(key);
            m.appendReplacement(sb, Matcher.quoteReplacement(val != null ? val : m.group(0)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    static void refreshWindowsRegistryPathInto(Map<String, String> env) {
        String machinePath = queryRegistryPathValue(
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", "Path");
        String userPath = queryRegistryPathValue("HKCU\\Environment", "Path");
        if (machinePath.isEmpty() && userPath.isEmpty()) {
            return;
        }
        String currentKey = "Path";
        String currentPath = "";
        for (String k : env.keySet()) {
            if ("path".equalsIgnoreCase(k)) {
                currentKey = k;
                currentPath = env.get(k);
                break;
            }
        }
        String merged = mergeWindowsPathEntries(machinePath, userPath, currentPath, env);
        if (!merged.isEmpty()) {
            env.put(currentKey, merged);
        }
    }

    private static String queryRegistryPathValue(String keyPath, String valueName) {
        String out = BoundedProcessRunner
                .runForSuccessStdout(List.of("reg", "query", keyPath, "/v", valueName), 1_200L, 16_384)
                .orElse("");
        return HostHardwareGuard.parseWindowsRegQueryValue(out, valueName);
    }

    static String resolveUserHomeDirectory() {
        for (String key : new String[]{"HOME", "USERPROFILE"}) {
            String val = System.getenv(key);
            if (val != null && !val.isBlank()) {
                try {
                    Path p = Path.of(val.trim()).toAbsolutePath().normalize();
                    if (Files.isDirectory(p)) {
                        return p.toString();
                    }
                } catch (RuntimeException ignored) {
                }
            }
        }
        String drive = System.getenv("HOMEDRIVE");
        String hpath = System.getenv("HOMEPATH");
        if (drive != null && !drive.isBlank() && hpath != null && !hpath.isBlank()) {
            try {
                Path p = Path.of(drive.trim() + hpath.trim()).toAbsolutePath().normalize();
                if (Files.isDirectory(p)) {
                    return p.toString();
                }
            } catch (RuntimeException ignored) {
            }
        }
        String propHome = System.getProperty("user.home", ".");
        try {
            Path p = Path.of(propHome).toAbsolutePath().normalize();
            if (Files.isDirectory(p)) {
                return p.toString();
            }
        } catch (RuntimeException ignored) {
        }
        return Path.of(".").toAbsolutePath().normalize().toString();
    }

    static String resolveWorkingDirectory(String requestedCwd) {
        String resolvedHome = resolveUserHomeDirectory();
        if (requestedCwd != null && !requestedCwd.isBlank()) {
            String trimmed = requestedCwd.trim();
            try {
                Path candidate;
                if ("~".equals(trimmed)) {
                    candidate = Path.of(resolvedHome).toAbsolutePath().normalize();
                } else if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
                    candidate = Path.of(resolvedHome).resolve(trimmed.substring(2)).toAbsolutePath().normalize();
                } else {
                    candidate = Path.of(trimmed).toAbsolutePath().normalize();
                }
                if (Files.isDirectory(candidate)) {
                    return candidate.toString();
                }
            } catch (RuntimeException ignored) {
            }
        }
        return resolvedHome;
    }

    static int clampDimension(int value, int defaultVal, int maxVal) {
        if (value <= 0) {
            return defaultVal;
        }
        return Math.min(value, maxVal);
    }

    static int parsePosixSignalNumber(String signalName) {
        boolean isMacOs = HostSudoSupport.OS_MACOS.equals(
                HostSudoSupport.detectHostOsFamily(System.getProperty("os.name", "Linux")));
        return parsePosixSignalNumber(signalName, isMacOs);
    }

    static int parsePosixSignalNumber(String signalName, boolean isMacOs) {
        if (signalName == null || signalName.isBlank()) {
            throw new IllegalArgumentException("signalName must not be blank");
        }
        String norm = signalName.trim().toUpperCase(Locale.ROOT);
        if (!norm.startsWith("SIG")) {
            norm = "SIG" + norm;
        }
        return switch (norm) {
            case "SIGHUP" -> 1;
            case "SIGINT" -> 2;
            case "SIGQUIT" -> 3;
            case "SIGKILL" -> 9;
            case "SIGTERM" -> 15;
            case "SIGCONT" -> isMacOs ? 19 : 18;
            case "SIGSTOP" -> isMacOs ? 17 : 19;
            case "SIGTSTP" -> isMacOs ? 18 : 20;
            case "SIGWINCH" -> 28;
            default -> throw new IllegalArgumentException("Unsupported POSIX signal: " + signalName);
        };
    }
}
