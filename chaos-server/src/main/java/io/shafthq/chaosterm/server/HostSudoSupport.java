package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.StrictJson;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * End-to-end, OS-agnostic {@code Allow sudo} capability detector, atomic {@code 0600}
 * {@code ~/.chaos-terminal/host-settings.json} store, and dual-layer Linux/macOS enforcement
 * guard (**disabled {@code false} by default**).
 *
 * <ul>
 *   <li><b>Supported hosts (Linux &amp; macOS with a trusted {@code sudo} binary):</b>
 *       {@code sudoSupported = true}, {@code allowSudo = false} by default.</li>
 *   <li><b>Unsupported hosts (Windows or systems without trusted {@code sudo}):</b>
 *       {@code sudoSupported = false}, {@code allowSudo = false} permanently.</li>
 *   <li><b>Dual-layer enforcement when {@code allowSudo == false}:</b>
 *       Linux sessions enforce kernel {@code PR_SET_NO_NEW_PRIVS} ({@code prctl(38, 1, 0, 0, 0)})
 *       per spawned PTY/{@code tmux} pane (keeping the {@code tmux} server daemon unlocked so newly
 *       opened tabs after enabling {@code Allow sudo} elevate without restarting the daemon), and
 *       both Linux and macOS prepend an owner-only {@code 0700} {@code bin-nosudo/sudo} shim to
 *       {@code PATH} that verifies {@code 0600 host-settings.json} on every invocation.</li>
 * </ul>
 */
public final class HostSudoSupport {

    public static final String OS_LINUX = "linux";
    public static final String OS_MACOS = "macos";
    public static final String OS_WINDOWS = "windows";

    public static final String DISABLED_MESSAGE =
            "ChaosTerminal: sudo is disabled by default. Enable \"Allow sudo\" in Settings on supported systems.";

    public static final String ENV_HOME_DIR_OVERRIDE = "CHAOSTERM_HOME_DIR";
    public static final String ENV_NOSUDO_BIN = "CHAOSTERM_NOSUDO_BIN";
    public static final String ENV_SUDO_ENABLED = "CHAOSTERM_SUDO_ENABLED";
    public static final String ENV_ALLOW_SUDO = "CHAOSTERM_ALLOW_SUDO";
    public static final String ENV_ENFORCE_NNP = "CHAOSTERM_ENFORCE_NNP";
    public static final String ENV_ORIG_ZDOTDIR = "CHAOSTERM_ORIG_ZDOTDIR";

    public static final List<String> TRUSTED_SUDO_PATHS = List.of(
            "/usr/bin/sudo",
            "/bin/sudo",
            "/usr/local/bin/sudo");

    private static final int MAX_HOST_SETTINGS_BYTES = 16_384;
    private static final int MAX_HOST_SETTINGS_DEPTH = 8;
    private static final List<String> TRUSTED_PYTHON3_PATHS = List.of(
            "/usr/bin/python3",
            "/bin/python3",
            "/usr/local/bin/python3",
            "/opt/homebrew/bin/python3");
    private static final String SHIM_SETTINGS_CHECK_PY =
            "import json,math,os,stat,sys\n"
                    + "p=sys.argv[1]\n"
                    + "if not hasattr(os,'O_NOFOLLOW'): sys.exit(1)\n"
                    + "fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|getattr(os,'O_NONBLOCK',0))\n"
                    + "try:\n"
                    + " st=os.fstat(fd)\n"
                    + " if not stat.S_ISREG(st.st_mode) or (st.st_mode&0o7777) not in (0o600,0o400) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or st.st_size>" + MAX_HOST_SETTINGS_BYTES + ": sys.exit(1)\n"
                    + " buf=bytearray()\n"
                    + " while len(buf)<=" + MAX_HOST_SETTINGS_BYTES + ":\n"
                    + "  ch=os.read(fd," + (MAX_HOST_SETTINGS_BYTES + 1) + "-len(buf))\n"
                    + "  if not ch: break\n"
                    + "  buf.extend(ch)\n"
                    + "finally:\n"
                    + " os.close(fd)\n"
                    + "if len(buf)>" + MAX_HOST_SETTINGS_BYTES + " or b'\\x00' in buf: sys.exit(1)\n"
                    + "text=bytes(buf).decode('utf-8')\n"
                    + "def _nd(pairs):\n"
                    + " d={}\n"
                    + " for k,v in pairs:\n"
                    + "  if k in d: raise ValueError()\n"
                    + "  d[k]=v\n"
                    + " return d\n"
                    + "def _bc(_): raise ValueError()\n"
                    + "obj=json.loads(text,object_pairs_hook=_nd,parse_constant=_bc)\n"
                    + "def _chk(v,d):\n"
                    + " if isinstance(v,dict):\n"
                    + "  if d>=" + MAX_HOST_SETTINGS_DEPTH + ": raise ValueError()\n"
                    + "  for x in v.values(): _chk(x,d+1)\n"
                    + " elif isinstance(v,list):\n"
                    + "  if d>=" + MAX_HOST_SETTINGS_DEPTH + ": raise ValueError()\n"
                    + "  for x in v: _chk(x,d+1)\n"
                    + " elif isinstance(v,float) and not math.isfinite(v): raise ValueError()\n"
                    + " elif type(v) is int and (v<-(1<<63) or v>=(1<<63)): raise ValueError()\n"
                    + "_chk(obj,0)\n"
                    + "sys.exit(0 if isinstance(obj,dict) and obj.get('allowSudo') is True else 1)\n";

    private static volatile Long cachedEffectiveUid;

    private static final Set<PosixFilePermission> PERMS_0700 =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> PERMS_0600 =
            PosixFilePermissions.fromString("rw-------");
    private static final Set<OpenOption> OPEN_READ_NOFOLLOW =
            Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);

    public record Snapshot(
            String hostOsFamily,
            boolean sudoSupported,
            boolean allowSudo,
            boolean daemonRestartNeededForSudo,
            String trustedSudoBinaryPath,
            Path hostSettingsPath,
            Path noSudoBinDir,
            Path nnpExecHelperPath,
            Path bashRcWrapperPath,
            Path zshWrapperDir,
            Path shEnvWrapperPath) {
    }

    private final Object lock = new Object();
    private final Path chaosHomeDir;
    private final Path hostSettingsPath;
    private final Path noSudoBinDir;
    private final Path sudoShimPath;
    private final Path nnpExecHelperPath;
    private final Path bashRcWrapperPath;
    private final Path zshWrapperDir;
    private final Path shEnvWrapperPath;
    private final String hostOsFamily;
    private final String trustedSudoBinaryPath;
    private final String trustedPython3BinaryPath;
    private final boolean sudoSupported;
    private final Path procSelfStatusPath;
    private volatile boolean allowSudo;

    public HostSudoSupport() {
        this(defaultChaosHomeDir(System.getenv()));
    }

    public HostSudoSupport(Path chaosHomeDir) {
        this(
                chaosHomeDir,
                System.getProperty("os.name", "Linux"),
                defaultTrustedSudoCandidates(),
                Path.of("/proc/self/status"));
    }

    public HostSudoSupport(
            Path chaosHomeDir,
            String osNameOverride,
            List<Path> sudoCandidatesOverride,
            Path procSelfStatusOverride) {
        this.chaosHomeDir = Objects.requireNonNull(chaosHomeDir, "chaosHomeDir must not be null")
                .toAbsolutePath()
                .normalize();
        this.hostSettingsPath = this.chaosHomeDir.resolve("host-settings.json");
        this.noSudoBinDir = this.chaosHomeDir.resolve("bin-nosudo");
        this.sudoShimPath = this.noSudoBinDir.resolve("sudo");
        this.nnpExecHelperPath = this.noSudoBinDir.resolve("chaosterm_nnp_exec.py");
        this.bashRcWrapperPath = this.noSudoBinDir.resolve("chaosterm_bashrc.sh");
        this.zshWrapperDir = this.noSudoBinDir.resolve("zdotdir");
        this.shEnvWrapperPath = this.noSudoBinDir.resolve("chaosterm_shrc.sh");
        this.hostOsFamily = detectHostOsFamily(osNameOverride);
        List<Path> candidates = (sudoCandidatesOverride == null)
                ? defaultTrustedSudoCandidates()
                : sudoCandidatesOverride;
        this.trustedSudoBinaryPath = detectTrustedSudoBinary(this.hostOsFamily, candidates);
        this.trustedPython3BinaryPath = OS_WINDOWS.equals(this.hostOsFamily) ? "" : resolveTrustedPython3BinaryPath();
        this.sudoSupported = !OS_WINDOWS.equals(this.hostOsFamily) && this.trustedSudoBinaryPath != null;
        this.procSelfStatusPath = procSelfStatusOverride;
        this.allowSudo = this.sudoSupported && readPersistedAllowSudoDefaultFalse(this.hostSettingsPath);
        if (OS_WINDOWS.equals(this.hostOsFamily)) {
            ensureHostSettingsInitializedQuietly();
        } else {
            ensureGuardFilesQuietly();
        }
    }

    public static Path defaultChaosHomeDir(Map<String, String> env) {
        Map<String, String> safeEnv = (env == null) ? System.getenv() : env;
        String override = safeEnv.get(ENV_HOME_DIR_OVERRIDE);
        if (override != null && !override.isBlank()) {
            return Path.of(override.trim()).toAbsolutePath().normalize();
        }
        return Path.of(PtySessionManager.resolveUserHomeDirectory(), ".chaos-terminal")
                .toAbsolutePath()
                .normalize();
    }

    private static List<Path> defaultTrustedSudoCandidates() {
        List<Path> out = new ArrayList<>(TRUSTED_SUDO_PATHS.size());
        for (String p : TRUSTED_SUDO_PATHS) {
            out.add(Path.of(p));
        }
        return out;
    }

    public static String detectHostOsFamily(String rawOsName) {
        String low = (rawOsName == null ? "" : rawOsName).toLowerCase(Locale.ROOT);
        if (low.contains("win")) {
            return OS_WINDOWS;
        }
        if (low.contains("mac") || low.contains("darwin")) {
            return OS_MACOS;
        }
        return OS_LINUX;
    }

    public static String detectTrustedSudoBinary(String osFamily, List<Path> candidatePaths) {
        if (OS_WINDOWS.equals(osFamily) || candidatePaths == null) {
            return null;
        }
        for (Path candidate : candidatePaths) {
            if (candidate == null) {
                continue;
            }
            try {
                if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                    return candidate.toAbsolutePath().normalize().toString();
                }
            } catch (RuntimeException ignored) {
            }
        }
        return null;
    }

    public static boolean parseLinuxProcNoNewPrivsLocked(String procSelfStatusText) {
        if (procSelfStatusText == null || procSelfStatusText.isBlank()) {
            return false;
        }
        for (String line : procSelfStatusText.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("NoNewPrivs:")) {
                String value = trimmed.substring("NoNewPrivs:".length()).trim();
                return "1".equals(value);
            }
        }
        return false;
    }

    public boolean isDaemonNoNewPrivsLocked() {
        if (!OS_LINUX.equals(hostOsFamily) || !sudoSupported || procSelfStatusPath == null) {
            return false;
        }
        try {
            if (!Files.isReadable(procSelfStatusPath)) {
                return false;
            }
            String txt = Files.readString(procSelfStatusPath, StandardCharsets.UTF_8);
            return parseLinuxProcNoNewPrivsLocked(txt);
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    public String hostOsFamily() {
        return hostOsFamily;
    }

    public boolean isSudoSupported() {
        return sudoSupported;
    }

    public boolean isAllowSudo() {
        return sudoSupported && allowSudo;
    }

    public Snapshot snapshot() {
        boolean effAllow = isAllowSudo();
        boolean restartNeeded = isDaemonNoNewPrivsLocked();
        return new Snapshot(
                hostOsFamily,
                sudoSupported,
                effAllow,
                restartNeeded,
                trustedSudoBinaryPath,
                hostSettingsPath,
                noSudoBinDir,
                nnpExecHelperPath,
                bashRcWrapperPath,
                zshWrapperDir,
                shEnvWrapperPath);
    }

    public Snapshot updateAllowSudo(boolean requestedAllowSudo) {
        synchronized (lock) {
            boolean effective = sudoSupported && requestedAllowSudo;
            this.allowSudo = effective;
            persistHostSettingsQuietly(effective);
            if (!OS_WINDOWS.equals(hostOsFamily)) {
                ensureGuardFilesQuietly();
            }
            return snapshot();
        }
    }

    /**
     * Configures environment variables for a managed POSIX PTY or {@code tmux} subprocess,
     * prepending {@code ~/.chaos-terminal/bin-nosudo} to {@code PATH} and setting kernel
     * {@code CHAOSTERM_ENFORCE_NNP} when {@code allowSudo == false} on Linux.
     */
    public void applyPosixLaunchEnvironment(Map<String, String> env, String targetShellBinary) {
        if (env == null || OS_WINDOWS.equals(hostOsFamily)) {
            return;
        }
        ensureGuardFilesQuietly();
        boolean effAllow = isAllowSudo();
        String flag = effAllow ? "1" : "0";
        env.put(ENV_SUDO_ENABLED, flag);
        env.put(ENV_ALLOW_SUDO, flag);
        env.put(ENV_NOSUDO_BIN, noSudoBinDir.toString());
        env.put(ENV_ENFORCE_NNP, (OS_LINUX.equals(hostOsFamily) && !effAllow) ? "1" : "0");

        String currentPath = env.get("PATH");
        env.put("PATH", prependPathDirectory(noSudoBinDir.toString(), currentPath));

        String shellBase = extractExecutableBasename(targetShellBinary);
        if ("zsh".equals(shellBase) && Files.isDirectory(zshWrapperDir)) {
            String prevZdot = env.get("ZDOTDIR");
            if (prevZdot != null && !prevZdot.isBlank() && !zshWrapperDir.toString().equals(prevZdot.trim())) {
                env.put(ENV_ORIG_ZDOTDIR, prevZdot.trim());
            }
            env.put("ZDOTDIR", zshWrapperDir.toString());
        } else if (("sh".equals(shellBase) || "dash".equals(shellBase)) && Files.isRegularFile(shEnvWrapperPath)) {
            env.put("ENV", shEnvWrapperPath.toString());
        }
    }

    /**
     * Rewrites login Bash invocations to use {@code chaosterm_bashrc.sh} so {@code /etc/profile}
     * and macOS {@code /usr/libexec/path_helper} cannot strip {@code bin-nosudo} from {@code PATH},
     * and optionally wraps the command in {@code chaosterm_nnp_exec.py} on Linux when
     * {@code wrapWithLinuxNnpExec} is true (used for {@code tmux respawn-pane} so the {@code tmux}
     * server daemon itself stays {@code NoNewPrivs: 0}).
     */
    public List<String> preparePosixShellCommand(
            List<String> commandArgv,
            String python3Binary,
            boolean wrapWithLinuxNnpExec) {
        if (commandArgv == null || commandArgv.isEmpty() || OS_WINDOWS.equals(hostOsFamily)) {
            return commandArgv;
        }
        ensureGuardFilesQuietly();
        List<String> adjusted = new ArrayList<>(commandArgv);
        String shellBase = extractExecutableBasename(adjusted.get(0));
        if ("bash".equals(shellBase)
                && adjusted.size() == 3
                && "--login".equals(adjusted.get(1))
                && "-i".equals(adjusted.get(2))
                && Files.isRegularFile(bashRcWrapperPath)) {
            adjusted = List.of(adjusted.get(0), "--rcfile", bashRcWrapperPath.toString(), "-i");
        }
        if (wrapWithLinuxNnpExec
                && OS_LINUX.equals(hostOsFamily)
                && !isAllowSudo()
                && Files.isRegularFile(nnpExecHelperPath)) {
            String pyBin = (python3Binary == null || python3Binary.isBlank()) ? "python3" : python3Binary;
            List<String> wrapped = new ArrayList<>(2 + adjusted.size());
            wrapped.add(pyBin);
            wrapped.add(nnpExecHelperPath.toString());
            wrapped.addAll(adjusted);
            return List.copyOf(wrapped);
        }
        return List.copyOf(adjusted);
    }

    static String prependPathDirectory(String firstDir, String existingPath) {
        if (firstDir == null || firstDir.isBlank()) {
            return existingPath == null ? "" : existingPath;
        }
        String sep = File.pathSeparator.equals(";") ? ";" : ":";
        if (existingPath == null || existingPath.isBlank()) {
            return firstDir;
        }
        List<String> parts = new ArrayList<>();
        parts.add(firstDir);
        for (String tok : existingPath.split(sep.equals(";") ? ";" : ":")) {
            String trimmed = tok.trim();
            if (!trimmed.isEmpty() && !firstDir.equals(trimmed)) {
                parts.add(trimmed);
            }
        }
        return String.join(sep, parts);
    }

    private static String extractExecutableBasename(String cmd0) {
        if (cmd0 == null || cmd0.isBlank()) {
            return "";
        }
        String s = cmd0.trim();
        int slash = Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\'));
        String base = (slash >= 0 && slash + 1 < s.length()) ? s.substring(slash + 1) : s;
        if (base.startsWith("-")) {
            base = base.substring(1);
        }
        return base.toLowerCase(Locale.ROOT);
    }

    private static String resolveTrustedPython3BinaryPath() {
        for (String fixedPath : TRUSTED_PYTHON3_PATHS) {
            try {
                Path candidate = Path.of(fixedPath);
                if (!candidate.isAbsolute()) {
                    continue;
                }
                Path real = candidate.toRealPath();
                if (!Files.isRegularFile(real) || !Files.isExecutable(real)) {
                    continue;
                }
                if (real.getFileSystem().supportedFileAttributeViews().contains("unix")) {
                    Map<String, Object> unixAttrs =
                            Files.readAttributes(real, "unix:mode,uid", LinkOption.NOFOLLOW_LINKS);
                    if (!(unixAttrs.get("mode") instanceof Number m)
                            || !(unixAttrs.get("uid") instanceof Number u)) {
                        continue;
                    }
                    if ((m.intValue() & 0022) != 0) {
                        continue;
                    }
                    long fileUid = u.longValue();
                    Long euid = currentEffectiveUid();
                    if (fileUid != 0L && (euid == null || fileUid != euid.longValue())) {
                        continue;
                    }
                }
                return real.toString();
            } catch (IOException | RuntimeException ignored) {
            }
        }
        return "";
    }

    private static Long currentEffectiveUid() {
        Long cached = cachedEffectiveUid;
        if (cached != null) {
            return cached;
        }
        Path procStatus = Path.of("/proc/self/status");
        try {
            if (Files.isReadable(procStatus)) {
                Long parsed = parseEffectiveUidFromProcStatus(Files.readString(procStatus, StandardCharsets.UTF_8));
                if (parsed != null) {
                    cachedEffectiveUid = parsed;
                    return parsed;
                }
            }
        } catch (IOException | RuntimeException ignored) {
        }
        for (String idPath : List.of("/usr/bin/id", "/bin/id")) {
            Path idBin = Path.of(idPath);
            try {
                if (!Files.isRegularFile(idBin) || !Files.isExecutable(idBin)) {
                    continue;
                }
                Optional<BoundedProcessRunner.ProcessResult> res =
                        BoundedProcessRunner.run(List.of(idPath, "-u"), 2_000L, 64);
                if (res.isPresent() && res.get().isSuccess() && !res.get().truncated()) {
                    long uid = Long.parseLong(res.get().stdout().trim());
                    if (uid >= 0L) {
                        cachedEffectiveUid = uid;
                        return uid;
                    }
                }
            } catch (RuntimeException ignored) {
            }
            return null;
        }
        return null;
    }

    private static Long parseEffectiveUidFromProcStatus(String procStatusText) {
        if (procStatusText == null || procStatusText.isEmpty()) {
            return null;
        }
        for (String line : procStatusText.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("Uid:")) {
                String[] fields = trimmed.substring("Uid:".length()).trim().split("\\s+");
                if (fields.length >= 2) {
                    long euid = Long.parseLong(fields[1]);
                    return euid >= 0L ? euid : null;
                }
                return null;
            }
        }
        return null;
    }

    private static boolean hasStrictPosixLsMode(Path settingsFile) {
        Path lsBin = Path.of("/bin/ls");
        try {
            if (!Files.isRegularFile(lsBin) || !Files.isExecutable(lsBin)) {
                return false;
            }
            Optional<BoundedProcessRunner.ProcessResult> res = BoundedProcessRunner.run(
                    List.of("/bin/ls", "-ld", "--", settingsFile.toString()),
                    null,
                    Map.of("LC_ALL", "C"),
                    2_000L,
                    1_024);
            if (res.isEmpty() || !res.get().isSuccess()) {
                return false;
            }
            String out = res.get().stdout();
            if (out.length() < 11) {
                return false;
            }
            String modeCol = out.substring(0, 10);
            char indicator = out.charAt(10);
            return ("-rw-------".equals(modeCol) || "-r--------".equals(modeCol))
                    && (indicator == ' ' || indicator == '.' || indicator == '@');
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static boolean readPersistedAllowSudoDefaultFalse(Path settingsFile) {
        if (settingsFile == null) {
            return false;
        }
        try {
            if (Files.isSymbolicLink(settingsFile) || !Files.isRegularFile(settingsFile, LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            BuildLockConfig.verifyStrictOwnerOnlyFile(settingsFile);
            PosixFileAttributeView posixView =
                    Files.getFileAttributeView(settingsFile, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (posixView != null) {
                Set<PosixFilePermission> perms = posixView.readAttributes().permissions();
                if (perms.contains(PosixFilePermission.OWNER_EXECUTE)) {
                    return false;
                }
            }
            if (settingsFile.getFileSystem().supportedFileAttributeViews().contains("unix")) {
                Map<String, Object> unixAttrs =
                        Files.readAttributes(settingsFile, "unix:nlink,mode,uid", LinkOption.NOFOLLOW_LINKS);
                if (!(unixAttrs.get("nlink") instanceof Number n)
                        || !(unixAttrs.get("mode") instanceof Number m)
                        || !(unixAttrs.get("uid") instanceof Number u)) {
                    return false;
                }
                if (n.longValue() != 1L) {
                    return false;
                }
                int perm = m.intValue() & 07777;
                if (perm != 0600 && perm != 0400) {
                    return false;
                }
                Long euid = currentEffectiveUid();
                if (euid == null || u.longValue() != euid.longValue()) {
                    return false;
                }
                if (!hasStrictPosixLsMode(settingsFile)) {
                    return false;
                }
            }
            try (InputStream in = Files.newInputStream(settingsFile, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                byte[] raw = in.readNBytes(MAX_HOST_SETTINGS_BYTES + 1);
                if (raw.length > MAX_HOST_SETTINGS_BYTES) {
                    return false;
                }
                for (byte b : raw) {
                    if (b == 0) {
                        return false;
                    }
                }
                CharsetDecoder utf8 = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT);
                String json = utf8.decode(ByteBuffer.wrap(raw)).toString();
                if (json.isEmpty()) {
                    return false;
                }
                Map<String, Object> parsed =
                        StrictJson.parseObject(json, MAX_HOST_SETTINGS_BYTES, MAX_HOST_SETTINGS_DEPTH);
                if (hasDuplicateJsonObjectKeys(json)) {
                    return false;
                }
                return Boolean.TRUE.equals(StrictJson.optBool(parsed, "allowSudo"));
            }
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean hasDuplicateJsonObjectKeys(String json) {
        if (json == null) {
            return true;
        }
        return new DuplicateKeyScanner(json).hasDuplicateOrMalformed();
    }

    private static final class DuplicateKeyScanner {
        private final String s;
        private int pos;

        private DuplicateKeyScanner(String s) {
            this.s = s;
        }

        private boolean hasDuplicateOrMalformed() {
            skipWs();
            if (scanValue(0)) {
                return true;
            }
            skipWs();
            return pos != s.length();
        }

        private boolean scanValue(int depth) {
            skipWs();
            if (pos >= s.length()) {
                return true;
            }
            char c = s.charAt(pos);
            if (c == '{') {
                return scanObject(depth + 1);
            }
            if (c == '[') {
                return scanArray(depth + 1);
            }
            if (c == '"') {
                return scanString() == null;
            }
            int start = pos;
            while (pos < s.length()) {
                char t = s.charAt(pos);
                if (t == ',' || t == '}' || t == ']' || t == ' ' || t == '\t' || t == '\n' || t == '\r') {
                    break;
                }
                pos++;
            }
            return pos == start;
        }

        private boolean scanObject(int depth) {
            if (depth > MAX_HOST_SETTINGS_DEPTH) {
                return true;
            }
            pos++;
            skipWs();
            if (pos < s.length() && s.charAt(pos) == '}') {
                pos++;
                return false;
            }
            Set<String> seenKeys = new HashSet<>();
            while (true) {
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != '"') {
                    return true;
                }
                String key = scanString();
                if (key == null || !seenKeys.add(key)) {
                    return true;
                }
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != ':') {
                    return true;
                }
                pos++;
                if (scanValue(depth)) {
                    return true;
                }
                skipWs();
                if (pos >= s.length()) {
                    return true;
                }
                char sep = s.charAt(pos++);
                if (sep == '}') {
                    return false;
                }
                if (sep != ',') {
                    return true;
                }
            }
        }

        private boolean scanArray(int depth) {
            if (depth > MAX_HOST_SETTINGS_DEPTH) {
                return true;
            }
            pos++;
            skipWs();
            if (pos < s.length() && s.charAt(pos) == ']') {
                pos++;
                return false;
            }
            while (true) {
                if (scanValue(depth)) {
                    return true;
                }
                skipWs();
                if (pos >= s.length()) {
                    return true;
                }
                char sep = s.charAt(pos++);
                if (sep == ']') {
                    return false;
                }
                if (sep != ',') {
                    return true;
                }
            }
        }

        private String scanString() {
            if (pos >= s.length() || s.charAt(pos) != '"') {
                return null;
            }
            pos++;
            StringBuilder sb = new StringBuilder(32);
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    return null;
                }
                if (c == '\\') {
                    if (pos >= s.length()) {
                        return null;
                    }
                    char esc = s.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > s.length()) {
                                return null;
                            }
                            int code = 0;
                            for (int i = 0; i < 4; i++) {
                                int d = asciiHexDigit(s.charAt(pos + i));
                                if (d < 0) {
                                    return null;
                                }
                                code = (code << 4) | d;
                            }
                            pos += 4;
                            sb.append((char) code);
                        }
                        default -> {
                            return null;
                        }
                    }
                } else {
                    sb.append(c);
                }
            }
            return null;
        }

        private static int asciiHexDigit(char h) {
            if (h >= '0' && h <= '9') {
                return h - '0';
            }
            if (h >= 'a' && h <= 'f') {
                return 10 + (h - 'a');
            }
            if (h >= 'A' && h <= 'F') {
                return 10 + (h - 'A');
            }
            return -1;
        }

        private void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }
    }

    private void persistHostSettingsQuietly(boolean effectiveAllowSudo) {
        try {
            String payload = "{\"allowSudo\":"
                    + effectiveAllowSudo
                    + ",\"updatedAtMs\":"
                    + System.currentTimeMillis()
                    + "}\n";
            ServerRetrospectiveStore.writeAtomicOwnerOnlyText(hostSettingsPath, payload);
        } catch (Exception ignored) {
        }
    }

    private void ensureHostSettingsInitializedQuietly() {
        synchronized (lock) {
            try {
                ServerRetrospectiveStore.ensureSecureDirectory(chaosHomeDir);
                if (!Files.exists(hostSettingsPath, LinkOption.NOFOLLOW_LINKS)) {
                    persistHostSettingsQuietly(false);
                }
            } catch (Exception ignored) {
            }
        }
    }

    private void ensureGuardFilesQuietly() {
        synchronized (lock) {
            try {
                ServerRetrospectiveStore.ensureSecureDirectory(chaosHomeDir);
                ServerRetrospectiveStore.ensureSecureDirectory(noSudoBinDir);
                ServerRetrospectiveStore.ensureSecureDirectory(zshWrapperDir);
                if (!Files.exists(hostSettingsPath, LinkOption.NOFOLLOW_LINKS)) {
                    persistHostSettingsQuietly(this.allowSudo && this.sudoSupported);
                }
                writeAtomicPosixFile(sudoShimPath, renderSudoShimScript(), true);
                writeAtomicPosixFile(nnpExecHelperPath, renderNnpExecPythonScript(), true);
                writeAtomicPosixFile(bashRcWrapperPath, renderBashRcWrapperScript(), false);
                writeAtomicPosixFile(shEnvWrapperPath, renderShEnvWrapperScript(), false);
                writeAtomicPosixFile(zshWrapperDir.resolve(".zshenv"), renderZshEnvScript(), false);
                writeAtomicPosixFile(zshWrapperDir.resolve(".zprofile"), renderZshProfileScript(), false);
                writeAtomicPosixFile(zshWrapperDir.resolve(".zshrc"), renderZshRcScript(), false);
            } catch (Exception ignored) {
            }
        }
    }

    private String renderSudoShimScript() {
        String quotedSettings = shSingleQuote(hostSettingsPath.toString());
        String quotedRealSudo = shSingleQuote(trustedSudoBinaryPath == null ? "" : trustedSudoBinaryPath);
        String quotedPython3 = shSingleQuote(trustedPython3BinaryPath == null ? "" : trustedPython3BinaryPath);
        String quotedPyCheck = shSingleQuote(SHIM_SETTINGS_CHECK_PY);
        String quotedDisabledMsg = shSingleQuote(DISABLED_MESSAGE);
        return "#!/bin/sh\n"
                + "CT_SETTINGS=" + quotedSettings + "\n"
                + "CT_REAL_SUDO=" + quotedRealSudo + "\n"
                + "CT_PYTHON3=" + quotedPython3 + "\n"
                + "CT_PY_CHECK=" + quotedPyCheck + "\n"
                + "CT_ALLOWED=0\n"
                + "if [ -n \"$CT_PYTHON3\" ] && [ -x \"$CT_PYTHON3\" ] && [ ! -L \"$CT_SETTINGS\" ] && [ -f \"$CT_SETTINGS\" ]; then\n"
                + "  CT_MODE=$(LC_ALL=C command -p ls -ld -- \"$CT_SETTINGS\" 2>/dev/null)\n"
                + "  case \"$CT_MODE\" in\n"
                + "    -r[w-]-------\\ *|-r[w-]-------.\\ *|-r[w-]-------@\\ *)\n"
                + "      if \"$CT_PYTHON3\" -I -S -c \"$CT_PY_CHECK\" \"$CT_SETTINGS\" >/dev/null 2>&1; then\n"
                + "        CT_ALLOWED=1\n"
                + "      fi\n"
                + "      ;;\n"
                + "  esac\n"
                + "fi\n"
                + "if [ \"$CT_ALLOWED\" != \"1\" ]; then\n"
                + "  printf '%s\\n' " + quotedDisabledMsg + " >&2\n"
                + "  exit 126\n"
                + "fi\n"
                + "if [ -r /proc/self/status ]; then\n"
                + "  if LC_ALL=C command -p grep -Eq '^NoNewPrivs:[[:space:]]*1[[:space:]]*$' /proc/self/status 2>/dev/null; then\n"
                + "    printf '%s\\n' 'ChaosTerminal: sudo is blocked in this tab (kernel NoNewPrivileges=1). Open a \"+ New Terminal\" tab (or refresh autostart to v4.2.0 if daemon-locked).' >&2\n"
                + "    exit 126\n"
                + "  fi\n"
                + "fi\n"
                + "if [ -n \"$CT_REAL_SUDO\" ] && [ -x \"$CT_REAL_SUDO\" ]; then\n"
                + "  exec \"$CT_REAL_SUDO\" \"$@\"\n"
                + "fi\n"
                + "printf '%s\\n' 'ChaosTerminal: sudo is not supported on this host OS.' >&2\n"
                + "exit 126\n";
    }

    private String renderNnpExecPythonScript() {
        String escapedBinDir = noSudoBinDir.toString().replace("\\", "\\\\").replace("\"", "\\\"");
        return "#!/usr/bin/env python3\n"
                + "import ctypes\n"
                + "import os\n"
                + "import sys\n\n"
                + "_NOSUDO_BIN = \"" + escapedBinDir + "\"\n"
                + "cur_path = os.environ.get(\"PATH\", \"\")\n"
                + "parts = [p for p in cur_path.split(\":\") if p and p != _NOSUDO_BIN]\n"
                + "os.environ[\"PATH\"] = \":\".join([_NOSUDO_BIN] + parts)\n"
                + "os.environ[\"" + ENV_NOSUDO_BIN + "\"] = _NOSUDO_BIN\n"
                + "os.environ[\"" + ENV_SUDO_ENABLED + "\"] = \"0\"\n"
                + "os.environ[\"" + ENV_ALLOW_SUDO + "\"] = \"0\"\n"
                + "os.environ[\"" + ENV_ENFORCE_NNP + "\"] = \"1\"\n"
                + "if sys.platform.startswith(\"linux\"):\n"
                + "    _libc = ctypes.CDLL(None, use_errno=True)\n"
                + "    if _libc.prctl(38, 1, 0, 0, 0) != 0:\n"
                + "        sys.stderr.write(\"ChaosTerminal: prctl(PR_SET_NO_NEW_PRIVS) failed\\n\")\n"
                + "        os._exit(126)\n"
                + "if len(sys.argv) < 2:\n"
                + "    os._exit(127)\n"
                + "os.execvp(sys.argv[1], sys.argv[1:])\n";
    }

    private String renderBashRcWrapperScript() {
        String quotedBin = shSingleQuote(noSudoBinDir.toString());
        return "# ChaosTerminal login+interactive bash wrapper preserving user profiles and bin-nosudo PATH guard\n"
                + "[ -r /etc/profile ] && . /etc/profile\n"
                + "if [ -r \"$HOME/.bash_profile\" ]; then\n"
                + "  . \"$HOME/.bash_profile\"\n"
                + "elif [ -r \"$HOME/.bash_login\" ]; then\n"
                + "  . \"$HOME/.bash_login\"\n"
                + "elif [ -r \"$HOME/.profile\" ]; then\n"
                + "  . \"$HOME/.profile\"\n"
                + "elif [ -r \"$HOME/.bashrc\" ]; then\n"
                + "  . \"$HOME/.bashrc\"\n"
                + "fi\n"
                + "export " + ENV_NOSUDO_BIN + "=" + quotedBin + "\n"
                + "case \":$PATH:\" in\n"
                + "  \":$" + ENV_NOSUDO_BIN + ":\"*) ;;\n"
                + "  *) export PATH=\"$" + ENV_NOSUDO_BIN + ":$PATH\" ;;\n"
                + "esac\n";
    }

    private String renderShEnvWrapperScript() {
        String quotedBin = shSingleQuote(noSudoBinDir.toString());
        return "export " + ENV_NOSUDO_BIN + "=" + quotedBin + "\n"
                + "case \":$PATH:\" in\n"
                + "  \":$" + ENV_NOSUDO_BIN + ":\"*) ;;\n"
                + "  *) export PATH=\"$" + ENV_NOSUDO_BIN + ":$PATH\" ;;\n"
                + "esac\n";
    }

    private static String renderZshEnvScript() {
        return "_ct_zd=\"${" + ENV_ORIG_ZDOTDIR + ":-$HOME}\"\n"
                + "[ -r \"$_ct_zd/.zshenv\" ] && . \"$_ct_zd/.zshenv\"\n"
                + "unset _ct_zd\n";
    }

    private static String renderZshProfileScript() {
        return "_ct_zd=\"${" + ENV_ORIG_ZDOTDIR + ":-$HOME}\"\n"
                + "[ -r \"$_ct_zd/.zprofile\" ] && . \"$_ct_zd/.zprofile\"\n"
                + "unset _ct_zd\n";
    }

    private String renderZshRcScript() {
        String quotedBin = shSingleQuote(noSudoBinDir.toString());
        return "_ct_zd=\"${" + ENV_ORIG_ZDOTDIR + ":-$HOME}\"\n"
                + "if [ -n \"${" + ENV_ORIG_ZDOTDIR + ":-}\" ]; then\n"
                + "  export ZDOTDIR=\"$" + ENV_ORIG_ZDOTDIR + "\"\n"
                + "  unset " + ENV_ORIG_ZDOTDIR + "\n"
                + "else\n"
                + "  unset ZDOTDIR\n"
                + "fi\n"
                + "[ -r \"$_ct_zd/.zshrc\" ] && . \"$_ct_zd/.zshrc\"\n"
                + "unset _ct_zd\n"
                + "export " + ENV_NOSUDO_BIN + "=" + quotedBin + "\n"
                + "export PATH=\"$" + ENV_NOSUDO_BIN + ":$PATH\"\n";
    }

    private static void applyPosixPermissionsQuietly(Path path, boolean posixSupported, Set<PosixFilePermission> perms) {
        if (!posixSupported) {
            return;
        }
        try {
            if (!Files.isSymbolicLink(path)) {
                Files.setPosixFilePermissions(path, perms);
            }
        } catch (UnsupportedOperationException | IOException ignored) {
        }
    }

    private static void writeAtomicPosixFile(Path target, String content, boolean executable) throws IOException {
        Path parent = target.getParent();
        if (parent == null) {
            throw new IOException("Target has no parent directory: " + target);
        }
        if (Files.isSymbolicLink(target)) {
            throw new SecurityException("Refusing symlink guard file: " + target.getFileName());
        }
        byte[] desired = content.getBytes(StandardCharsets.UTF_8);
        boolean posix = false;
        try {
            posix = parent.getFileSystem().supportedFileAttributeViews().contains("posix");
        } catch (Exception ignored) {
        }
        Set<PosixFilePermission> targetPerms = executable ? PERMS_0700 : PERMS_0600;

        if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            try (InputStream in = Files.newInputStream(target, OPEN_READ_NOFOLLOW.toArray(new OpenOption[0]))) {
                byte[] existing = in.readNBytes(desired.length + 1);
                if (java.util.Arrays.equals(existing, desired)) {
                    applyPosixPermissionsQuietly(target, posix, targetPerms);
                    return;
                }
            } catch (IOException ignored) {
            }
        }

        FileAttribute<?>[] attrs = posix
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(targetPerms)}
                : new FileAttribute<?>[0];
        Path tmp = Files.createTempFile(parent, "." + target.getFileName() + "-", ".tmp", attrs);
        try {
            try (FileChannel ch = FileChannel.open(
                    tmp,
                    Set.of(StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS))) {
                ByteBuffer buf = ByteBuffer.wrap(desired);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
                ch.force(true);
            }
            if (posix) {
                applyPosixPermissionsQuietly(tmp, true, targetPerms);
            } else if (executable) {
                tmp.toFile().setExecutable(true, true);
            }
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
            applyPosixPermissionsQuietly(target, posix, targetPerms);
        } finally {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
            }
        }
    }

    private static String shSingleQuote(String s) {
        if (s == null) {
            return "''";
        }
        return "'" + s.replace("'", "'\"'\"'") + "'";
    }
}
