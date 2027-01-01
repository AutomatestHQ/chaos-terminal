package io.shafthq.chaosterm.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 5-tier runtime version resolver, bijective Android {@code versionCode} codec, and release-target
 * parity helper for ChaosTerminal (Android minSdk 29 zero-desugar safe).
 *
 * <p>Precedence:
 * 1) {@code CHAOSTERM_DERIVED_VERSION} env
 * 2) {@code CHAOSTERM_RELEASE_META_PATH} env (no-symlink regular file, {@code <= 65536} bytes)
 * 3) explicit {@code releaseMetaFile} (no-symlink regular file, {@code <= 65536} bytes)
 * 4) classpath {@code META-INF/chaos-terminal/release-meta.json}
 * 5) tracked offline fallback ({@code 4.3.5})
 */
public final class ChaosTerminalVersion {
  public static final String ENV_DERIVED_VERSION = "CHAOSTERM_DERIVED_VERSION";
  public static final String ENV_RELEASE_META_PATH = "CHAOSTERM_RELEASE_META_PATH";
  public static final String CLASSPATH_RELEASE_META = "META-INF/chaos-terminal/release-meta.json";
  public static final String FALLBACK_VERSION = "4.3.5";
  public static final int FALLBACK_VERSION_CODE = 31;
  public static final int MAJOR = 4;
  public static final int MAX_INDEX_PER_DAY = 999;
  public static final int MAX_DAYS_SINCE_EPOCH = 99_999;
  public static final int MAX_ANDROID_VERSION_CODE = 2_100_000_000;
  public static final int MAX_MAJOR = MAX_ANDROID_VERSION_CODE / 100_000_000;

  private static final LocalDate EPOCH_DAY = LocalDate.of(2026, 1, 1);
  private static final int MAX_META_BYTES = 65_536;
  private static final Pattern COMMIT_VERSION_RE =
      Pattern.compile("^([1-9]\\d*)\\.(\\d{8})\\.(0|[1-9]\\d*)$");
  private static final Pattern LEGACY_SEMVER_RE =
      Pattern.compile("^(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)$");
  private static final Pattern COMMIT_SHA_RE = Pattern.compile("^[0-9a-f]{7,40}$");

  private ChaosTerminalVersion() {}

  public static boolean isValidVersion(String raw) {
    if (raw == null || raw.trim().isEmpty()) return false;
    String v = stripV(raw);
    if (COMMIT_VERSION_RE.matcher(v).matches()) {
      return isValidCommitVersion(v);
    }
    return LEGACY_SEMVER_RE.matcher(v).matches();
  }

  public static boolean isValidCommitVersion(String raw) {
    if (raw == null || raw.trim().isEmpty()) return false;
    try {
      versionToAndroidCode(raw);
      return true;
    } catch (IllegalArgumentException ex) {
      return false;
    }
  }

  public static int versionToAndroidCode(String raw) {
    if (raw == null || raw.trim().isEmpty()) {
      throw new IllegalArgumentException("Commit-derived version is blank");
    }
    String v = stripV(raw);
    Matcher m = COMMIT_VERSION_RE.matcher(v);
    if (!m.matches()) {
      throw new IllegalArgumentException("Invalid commit-derived version: " + raw);
    }
    long major;
    int index;
    try {
      major = Long.parseLong(m.group(1));
      index = Integer.parseInt(m.group(3));
    } catch (NumberFormatException ex) {
      throw new IllegalArgumentException("Version numeric component overflow: " + raw, ex);
    }
    if (major < 1L || major > MAX_MAJOR) {
      throw new IllegalArgumentException("Version major out of range 1.." + MAX_MAJOR + ": " + major);
    }
    if (index < 0 || index > MAX_INDEX_PER_DAY) {
      throw new IllegalArgumentException("Commit index out of range 0.." + MAX_INDEX_PER_DAY + ": " + index);
    }
    LocalDate date = parseStrictDate(m.group(2));
    long days = ChronoUnit.DAYS.between(EPOCH_DAY, date);
    if (days < 0L || days > MAX_DAYS_SINCE_EPOCH) {
      throw new IllegalArgumentException("Date outside supported epoch window: " + m.group(2));
    }
    long code;
    try {
      long majorPart = Math.multiplyExact(major, 100_000_000L);
      long daysPart = Math.multiplyExact(days, 1_000L);
      code = Math.addExact(Math.addExact(majorPart, daysPart), (long) index);
    } catch (ArithmeticException ex) {
      throw new IllegalArgumentException("Derived Android versionCode overflow: " + raw, ex);
    }
    if (code <= 0L || code > MAX_ANDROID_VERSION_CODE) {
      throw new IllegalArgumentException("Derived Android versionCode out of valid range: " + code);
    }
    return (int) code;
  }

  public static String androidCodeToVersion(int code) {
    if (code <= 0 || code > MAX_ANDROID_VERSION_CODE) {
      throw new IllegalArgumentException("Invalid Android versionCode: " + code);
    }
    int major = code / 100_000_000;
    int rem = code % 100_000_000;
    int days = rem / 1_000;
    int index = rem % 1_000;
    if (major < 1 || index > MAX_INDEX_PER_DAY) {
      throw new IllegalArgumentException("Not a bijective commit-derived Android versionCode: " + code);
    }
    LocalDate d = EPOCH_DAY.plusDays(days);
    String dateStr = String.format(Locale.ROOT, "%04d%02d%02d", d.getYear(), d.getMonthValue(), d.getDayOfMonth());
    return major + "." + dateStr + "." + index;
  }

  public static String resolveVersion(String fallback) {
    return resolveVersion(System.getenv(), null, fallback);
  }

  public static String resolveVersion(Map<String, String> env, Path releaseMetaFile, String fallback) {
    String fb = (fallback != null && !fallback.trim().isEmpty()) ? fallback.trim() : FALLBACK_VERSION;
    if (env != null) {
      String fromEnv = env.get(ENV_DERIVED_VERSION);
      if (isValidVersion(fromEnv)) return stripV(fromEnv);
      String metaEnv = env.get(ENV_RELEASE_META_PATH);
      if (metaEnv != null && !metaEnv.trim().isEmpty()) {
        try {
          String v = readVersionFromRegularFile(Paths.get(metaEnv.trim()));
          if (isValidVersion(v)) return stripV(v);
        } catch (InvalidPathException ignored) {
          // Malformed Tier-2 path falls through cleanly to Tier 3..5.
        }
      }
    }
    if (releaseMetaFile != null) {
      String v = readVersionFromRegularFile(releaseMetaFile);
      if (isValidVersion(v)) return stripV(v);
    }
    String cpVer = readVersionFromClasspath();
    if (isValidVersion(cpVer)) return stripV(cpVer);
    return fb;
  }

  public static boolean isUpToDateWithReleaseTarget(String installedCommit, String targetCommitish) {
    if (installedCommit == null || targetCommitish == null) return false;
    String a = installedCommit.trim().toLowerCase(Locale.ROOT);
    String b = targetCommitish.trim().toLowerCase(Locale.ROOT);
    if (!COMMIT_SHA_RE.matcher(a).matches() || !COMMIT_SHA_RE.matcher(b).matches()) return false;
    return a.equals(b) || a.startsWith(b) || b.startsWith(a);
  }

  private static LocalDate parseStrictDate(String yyyymmdd) {
    try {
      int year = Integer.parseInt(yyyymmdd.substring(0, 4));
      int month = Integer.parseInt(yyyymmdd.substring(4, 6));
      int day = Integer.parseInt(yyyymmdd.substring(6, 8));
      return LocalDate.of(year, month, day);
    } catch (DateTimeException | NumberFormatException ex) {
      throw new IllegalArgumentException("Invalid calendar date: " + yyyymmdd, ex);
    }
  }

  private static String stripV(String raw) {
    String t = raw.trim();
    return t.startsWith("v") ? t.substring(1) : t;
  }

  /**
   * Reads and validates the canonical {@code version} string from a single {@code RELEASE_META.json}
   * regular file using {@link LinkOption#NOFOLLOW_LINKS} ({@code O_NOFOLLOW}) and a 64 KiB cap.
   * Returns {@code null} when missing, symlinked, oversized, or invalid.
   */
  public static String readReleaseMetaVersion(Path releaseMetaFile) {
    return readVersionFromRegularFile(releaseMetaFile);
  }

  /**
   * Reads a regular metadata file without following symlinks and with a strict 64 KiB cap.
   * Note: Java NIO on Android minSdk 29 does not expose POSIX {@code O_NONBLOCK}; callers should
   * point {@code CHAOSTERM_RELEASE_META_PATH} only at trusted, non-world-writable directories.
   */
  private static String readVersionFromRegularFile(Path p) {
    try {
      if (p == null) return null;
      BasicFileAttributes attrs = Files.readAttributes(p, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      if (!attrs.isRegularFile() || attrs.isSymbolicLink() || attrs.size() > MAX_META_BYTES) {
        return null;
      }
      try (InputStream in = Files.newInputStream(p, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
        String json = readBoundedUtf8(in);
        return json == null ? null : extractVersionField(json);
      }
    } catch (IOException | RuntimeException ex) {
      return null;
    }
  }

  private static String readVersionFromClasspath() {
    ClassLoader cl = ChaosTerminalVersion.class.getClassLoader();
    if (cl == null) return null;
    try (InputStream in = cl.getResourceAsStream(CLASSPATH_RELEASE_META)) {
      if (in == null) return null;
      String json = readBoundedUtf8(in);
      return json == null ? null : extractVersionField(json);
    } catch (IOException | RuntimeException ex) {
      return null;
    }
  }

  private static String readBoundedUtf8(InputStream in) throws IOException {
    ByteArrayOutputStream baos = new ByteArrayOutputStream();
    byte[] buf = new byte[4096];
    int total = 0;
    int n;
    while ((n = in.read(buf)) != -1) {
      total += n;
      if (total > MAX_META_BYTES) return null;
      baos.write(buf, 0, n);
    }
    return new String(baos.toByteArray(), StandardCharsets.UTF_8);
  }

  private static String extractVersionField(String json) {
    if (json == null || json.trim().isEmpty()) return null;
    try {
      Map<String, Object> m = StrictJson.parseObjectRejectingDuplicateKeys(json, MAX_META_BYTES, StrictJson.DEFAULT_MAX_DEPTH);
      String version = StrictJson.optString(m, "version");
      if (version == null) return null;
      String trimmed = version.trim();
      if (trimmed.startsWith("v") || !isValidVersion(trimmed)) return null;
      if (COMMIT_VERSION_RE.matcher(trimmed).matches()) {
        Object vcObj = m.get("android_version_code");
        if (!(vcObj instanceof Number) || vcObj instanceof Double || vcObj instanceof Float) {
          return null;
        }
        long vc = ((Number) vcObj).longValue();
        if (vc != (long) versionToAndroidCode(trimmed)) {
          return null;
        }
      }
      return trimmed;
    } catch (IllegalArgumentException ex) {
      return null;
    }
  }
}
