package io.shafthq.chaosterm.core;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Runtime version resolver for ChaosTerminal.
 * Precedence: CHAOSTERM_DERIVED_VERSION env, non-shallow git first-parent UTC history,
 * CHAOSTERM_RELEASE_META_PATH, classpath META-INF/chaos-terminal/release-meta.json,
 * tracked offline fallback.
 */
public final class ChaosTerminalVersion {
  public static final String ENV_DERIVED_VERSION = "CHAOSTERM_DERIVED_VERSION";
  public static final String ENV_RELEASE_META_PATH = "CHAOSTERM_RELEASE_META_PATH";
  public static final String CLASSPATH_RELEASE_META = "META-INF/chaos-terminal/release-meta.json";
  public static final String FALLBACK_VERSION = "4.3.5";
  public static final int FALLBACK_VERSION_CODE = 31;
  public static final int MAJOR = 4;

  private static final Pattern COMMIT_VERSION_RE = Pattern.compile("^[1-9]\\d*\\.\\d{8}\\.\\d+$");
  private static final Pattern LEGACY_SEMVER_RE = Pattern.compile("^\\d+\\.\\d+\\.\\d+$");
  private static final Pattern COMMIT_SHA_RE = Pattern.compile("^[0-9a-f]{7,40}$");
  private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);

  private ChaosTerminalVersion() {}

  public static boolean isValidVersion(String raw) {
    if (raw == null || raw.trim().isEmpty()) return false;
    String v = raw.trim();
    if (v.startsWith("v")) v = v.substring(1);
    return COMMIT_VERSION_RE.matcher(v).matches() || LEGACY_SEMVER_RE.matcher(v).matches();
  }

  public static String resolveVersion(String fallback) {
    return resolveVersion(System.getenv(), null, fallback);
  }

  public static String runtimeVersion() {
    return resolveVersion(FALLBACK_VERSION);
  }

  public static String resolveVersion(Map<String, String> env, Path releaseMetaFile, String fallback) {
    String fb = (fallback != null && !fallback.trim().isEmpty()) ? fallback.trim() : FALLBACK_VERSION;
    if (env != null) {
      String fromEnv = env.get(ENV_DERIVED_VERSION);
      if (isValidVersion(fromEnv)) return stripV(fromEnv);
      String metaEnv = env.get(ENV_RELEASE_META_PATH);
      if (metaEnv != null && !metaEnv.trim().isEmpty()) {
        String v = readVersionFromRegularFile(Path.of(metaEnv.trim()));
        if (isValidVersion(v)) return stripV(v);
      }
    }
    if (releaseMetaFile != null) {
      String v = readVersionFromRegularFile(releaseMetaFile);
      if (isValidVersion(v)) return stripV(v);
    }
    String gitVer = deriveFromGitQuietly();
    if (isValidVersion(gitVer)) return gitVer;
    String cpVer = readVersionFromClasspath();
    if (isValidVersion(cpVer)) return stripV(cpVer);
    return fb;
  }

  public static boolean isUpToDateWithReleaseTarget(String installedCommit, String targetCommitish) {
    if (installedCommit == null || targetCommitish == null) return false;
    String a = installedCommit.trim().toLowerCase(java.util.Locale.ROOT);
    String b = targetCommitish.trim().toLowerCase(java.util.Locale.ROOT);
    if (!COMMIT_SHA_RE.matcher(a).matches() || !COMMIT_SHA_RE.matcher(b).matches()) return false;
    return a.equals(b) || a.startsWith(b) || b.startsWith(a);
  }

  static String deriveFromGitQuietly() {
    try {
      Path root = findRepoRoot();
      if (root == null) return null;
      String shallow = git(root, "rev-parse", "--is-shallow-repository");
      if (shallow == null || "true".equalsIgnoreCase(shallow.trim())) return null;
      String sha = git(root, "rev-parse", "HEAD");
      if (sha == null || sha.trim().isEmpty()) return null;
      String ts = git(root, "show", "-s", "--format=%ct", sha.trim());
      if (ts == null || ts.trim().isEmpty()) return null;
      Instant head = Instant.ofEpochSecond(Long.parseLong(ts.trim()));
      String day = DAY.format(head);
      String log = git(root, "log", "--first-parent", "--format=%H %ct", sha.trim());
      if (log == null) return null;
      int sameDay = 0;
      boolean found = false;
      for (String line : log.split("\n")) {
        String[] parts = line.trim().split("\\s+");
        if (parts.length != 2) continue;
        Instant dt = Instant.ofEpochSecond(Long.parseLong(parts[1]));
        String dayI = DAY.format(dt);
        if (dayI.compareTo(day) < 0) break;
        if (day.equals(dayI)) {
          sameDay++;
          if (parts[0].equals(sha.trim())) found = true;
        }
      }
      if (!found || sameDay < 1) return null;
      return MAJOR + "." + day + "." + (sameDay - 1);
    } catch (RuntimeException ex) {
      return null;
    }
  }

  private static Path findRepoRoot() {
    List<Path> starts = new ArrayList<>();
    starts.add(Path.of(System.getProperty("user.dir", ".")).toAbsolutePath().normalize());
    try {
      Path code = Path.of(ChaosTerminalVersion.class.getProtectionDomain().getCodeSource().getLocation().toURI());
      starts.add(Files.isRegularFile(code) ? code.getParent() : code);
    } catch (Exception ignored) {
      // Classpath location is optional.
    }
    for (Path start : starts) {
      Path cur = start;
      for (int i = 0; i < 8 && cur != null; i++) {
        if (Files.exists(cur.resolve(".git"))) return cur;
        cur = cur.getParent();
      }
    }
    return null;
  }

  private static String git(Path root, String... args) {
    try {
      List<String> cmd = new ArrayList<>();
      cmd.add("git");
      for (String arg : args) cmd.add(arg);
      Process p = new ProcessBuilder(cmd).directory(root.toFile()).redirectErrorStream(true).start();
      if (!p.waitFor(5, TimeUnit.SECONDS)) {
        p.destroyForcibly();
        return null;
      }
      String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
      return p.exitValue() == 0 ? out : null;
    } catch (IOException | InterruptedException ex) {
      if (ex instanceof InterruptedException) Thread.currentThread().interrupt();
      return null;
    }
  }

  private static String stripV(String raw) {
    String t = raw.trim();
    return t.startsWith("v") ? t.substring(1) : t;
  }

  private static String readVersionFromRegularFile(Path p) {
    try {
      if (Files.isSymbolicLink(p) || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) return null;
      if (Files.size(p) > 65_536L) return null;
      String json = new String(Files.readAllBytes(p), StandardCharsets.UTF_8);
      return extractVersionField(json);
    } catch (IOException | RuntimeException ex) {
      return null;
    }
  }

  private static String readVersionFromClasspath() {
    try (InputStream in = ChaosTerminalVersion.class.getClassLoader().getResourceAsStream(CLASSPATH_RELEASE_META)) {
      if (in == null) return null;
      byte[] bytes = in.readNBytes(65_536);
      return extractVersionField(new String(bytes, StandardCharsets.UTF_8));
    } catch (IOException | RuntimeException ex) {
      return null;
    }
  }

  private static String extractVersionField(String json) {
    if (json == null || json.trim().isEmpty()) return null;
    try {
      Map<String, Object> m = StrictJson.parseObjectRejectingDuplicateKeys(json, 65_536, StrictJson.DEFAULT_MAX_DEPTH);
      return StrictJson.optString(m, "version");
    } catch (IllegalArgumentException ex) {
      return null;
    }
  }
}
