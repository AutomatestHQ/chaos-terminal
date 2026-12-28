#!/usr/bin/env bash
# Deterministic zero-Gradle / zero-AAR standalone Android API 35+ APK builder for io.shafthq.chaosterm.android (ChaosTerminal).
# Pipeline: JDK/SDK preflight -> stage 0600 AndroidManifest.merged.xml -> aapt2 compile -> aapt2 link -> javac --release 17 -> d8 --min-api 29 -> zipfile (1980-01-01) -> zipalign -> apksigner (env: secrets, RETRO-CARBON-16)
set -euo pipefail

RUN_JVM_TESTS=0
ALLOW_EPHEMERAL_DEBUG_KEYSTORE=0
if [ "${CHAOSTERM_ALLOW_EPHEMERAL_DEBUG_KEYSTORE:-0}" = "1" ]; then
  ALLOW_EPHEMERAL_DEBUG_KEYSTORE=1
fi
for arg in "$@"; do
  case "$arg" in
    --run-jvm-tests)
      RUN_JVM_TESTS=1
      ;;
    --ephemeral-debug-keystore)
      ALLOW_EPHEMERAL_DEBUG_KEYSTORE=1
      ;;
    -h|--help)
      echo "Usage: bash android-app/build-apk.sh [--run-jvm-tests] [--ephemeral-debug-keystore]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$arg'. Usage: bash android-app/build-apk.sh [--run-jvm-tests] [--ephemeral-debug-keystore]" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
M2_REPO="${MAVEN_REPO_LOCAL:-$HOME/.m2/repository}"

IS_WINDOWS=0
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*)
    IS_WINDOWS=1
    ;;
esac

resolve_sdk_bin() {
  local base="$1"
  if [ "$IS_WINDOWS" -eq 1 ]; then
    if [ -f "${base}.bat" ]; then
      printf '%s\n' "${base}.bat"
      return 0
    fi
    if [ -f "${base}.exe" ]; then
      printf '%s\n' "${base}.exe"
      return 0
    fi
  fi
  printf '%s\n' "$base"
}

to_host_path() {
  local p="$1"
  if [ "$IS_WINDOWS" -eq 1 ] && command -v cygpath >/dev/null 2>&1; then
    cygpath -w -- "$p"
  else
    printf '%s\n' "$p"
  fi
}

to_posix_path() {
  local p="$1"
  if [ -z "$p" ]; then
    return 0
  fi
  if [ "${IS_WINDOWS:-0}" -eq 1 ]; then
    if command -v cygpath >/dev/null 2>&1; then
      cygpath -u -- "$p"
    else
      printf '%s\n' "${p//\\//}"
    fi
  else
    printf '%s\n' "$p"
  fi
}

CP_SEP=":"
if [ "$IS_WINDOWS" -eq 1 ]; then
  CP_SEP=";"
fi

resolve_python_bin() {
  local cand
  for cand in "${CHAOSTERM_PYTHON_BIN:-}" python3 python; do
    [ -n "$cand" ] || continue
    if (command -v "$cand" >/dev/null 2>&1 || [ -x "$cand" ]) && "$cand" -c "import sys; assert sys.version_info >= (3, 10)" >/dev/null 2>&1; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

PYTHON_BIN="${PYTHON_BIN:-$(resolve_python_bin || true)}"
if [ -z "$PYTHON_BIN" ] || ! "$PYTHON_BIN" -c "import sys; assert sys.version_info >= (3, 10)" >/dev/null 2>&1; then
  echo "ERROR: Required Python 3.10+ interpreter not found on PATH." >&2
  echo "fix-next: Install Python 3.10+ and ensure 'python3' (or 'python') is on PATH." >&2
  exit 1
fi

parse_jdk_major() {
  local raw="$1"
  "$PYTHON_BIN" -c '
import re, sys
lines = []
for raw_ln in sys.argv[1].splitlines():
    ln = raw_ln.strip()
    if not ln:
        continue
    if re.match(r"^(?:NOTE:\s+)?Picked up\s+", ln, re.IGNORECASE):
        continue
    if re.match(r"^(?:(?:warning|error):|(?:openjdk|java)\b[^\"\r\n]*?\bvm\s+warning:)", ln, re.IGNORECASE):
        continue
    lines.append(ln)
if not lines:
    sys.exit(1)
ver_tag = (
    r"(?:(?:ea|ga|rc|beta|alpha|internal|lts)(?:\.?\d+)?|b\d+|\d+[A-Za-z][A-Za-z0-9.-]*)"
)
ver = (
    r"(\d+)(?:\.(\d+)(?:\.\d+)*)?(?:_\d+)?"
    rf"(?:-{ver_tag}(?:\.\d+)*)?"
    r"(?:\+\d+(?:-[A-Za-z0-9.-]+)?)?"
)
m = None
for pat in (
    rf"^javac\s+{ver}(?:\s|$)",
    rf"^(?:openjdk|java)(?:\s+version)?\s+\"{ver}\"(?:\s|$)",
    rf"^(?:openjdk|java)(?:\s+version)?\s+{ver}(?:\s|$)",
    rf"^{ver}$",
):
    for ln in lines:
        m = re.match(pat, ln, re.IGNORECASE)
        if m:
            break
    if m:
        break
if not m:
    sys.exit(1)
major = int(m.group(1))
if major == 1 and m.group(2):
    major = int(m.group(2))
print(major)
' "$raw" 2>/dev/null || true
}

validate_jdk_preflight() {
  local min_major=17
  local java_home_posix=""
  local jh_javac="" jh_java="" jh_keytool=""
  local jh_javac_ver="" jh_javac_major="" jh_java_ver="" jh_java_major=""
  local path_javac="" path_java="" path_javac_ver="" path_javac_major="" path_java_ver="" path_java_major=""

  if [ -n "${JAVA_HOME:-}" ]; then
    java_home_posix="$(to_posix_path "$JAVA_HOME")"
    if [ ! -d "$java_home_posix" ]; then
      echo "ERROR: JAVA_HOME does not exist: $JAVA_HOME" >&2
      echo "fix-next: Point JAVA_HOME to an installed JDK 17 or JDK 21+ directory (e.g. export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64)." >&2
      exit 1
    fi
    jh_javac="$java_home_posix/bin/javac"
    jh_java="$java_home_posix/bin/java"
    jh_keytool="$java_home_posix/bin/keytool"
    if [ "$IS_WINDOWS" -eq 1 ]; then
      [ -f "${jh_javac}.exe" ] && jh_javac="${jh_javac}.exe"
      [ -f "${jh_java}.exe" ] && jh_java="${jh_java}.exe"
      [ -f "${jh_keytool}.exe" ] && jh_keytool="${jh_keytool}.exe"
    fi
    for req_jh in "$jh_javac" "$jh_java" "$jh_keytool"; do
      if [ ! -x "$req_jh" ] && [ ! -f "$req_jh" ]; then
        echo "ERROR: JAVA_HOME is missing required JDK binary: $req_jh" >&2
        echo "fix-next: Set JAVA_HOME to a full JDK (not a JRE) version 17 or 21+ supporting --release 17." >&2
        exit 1
      fi
    done
    jh_javac_ver="$("$jh_javac" -version 2>&1 || true)"
    jh_javac_major="$(parse_jdk_major "$jh_javac_ver")"
    jh_java_ver="$("$jh_java" -version 2>&1 || true)"
    jh_java_major="$(parse_jdk_major "$jh_java_ver")"
    if [ -z "$jh_javac_major" ] || [ "$jh_javac_major" -lt "$min_major" ] || [ -z "$jh_java_major" ] || [ "$jh_java_major" -lt "$min_major" ]; then
      echo "ERROR: JAVA_HOME ($JAVA_HOME) uses unsupported JDK major (javac=${jh_javac_ver:-unknown}, java=${jh_java_ver:-unknown}); JDK ${min_major}+ (JDK 17/21+) is required for --release 17 and Android d8/apksigner." >&2
      echo "fix-next: Install JDK 17 or JDK 21+ and update JAVA_HOME and PATH." >&2
      exit 1
    fi
  fi

  for host_tool in javac java keytool; do
    if ! command -v "$host_tool" >/dev/null 2>&1; then
      echo "ERROR: Required build tool '$host_tool' is not installed on PATH." >&2
      echo "fix-next: Install JDK 17 or JDK 21+ and add \$JAVA_HOME/bin to PATH." >&2
      exit 1
    fi
  done

  path_javac="$(command -v javac)"
  path_java="$(command -v java)"
  path_javac_ver="$("$path_javac" -version 2>&1 || true)"
  path_javac_major="$(parse_jdk_major "$path_javac_ver")"
  path_java_ver="$("$path_java" -version 2>&1 || true)"
  path_java_major="$(parse_jdk_major "$path_java_ver")"

  if [ -z "$path_javac_major" ] || [ "$path_javac_major" -lt "$min_major" ]; then
    echo "ERROR: Active javac (${path_javac_ver:-unknown}) is below required JDK ${min_major}+ for --release 17 compilation." >&2
    echo "fix-next: Activate JDK 17 or JDK 21+ (e.g. export PATH=\"/usr/lib/jvm/java-21-openjdk-amd64/bin:\$PATH\")." >&2
    exit 1
  fi
  if [ -z "$path_java_major" ] || [ "$path_java_major" -lt "$min_major" ]; then
    echo "ERROR: Active java (${path_java_ver:-unknown}) is below required JDK ${min_major}+ for Android d8/apksigner." >&2
    echo "fix-next: Activate JDK 17 or JDK 21+ on PATH and JAVA_HOME." >&2
    exit 1
  fi
  if [ "$path_javac_major" -ne "$path_java_major" ]; then
    echo "ERROR: PATH javac (JDK $path_javac_major) and java (JDK $path_java_major) versions differ." >&2
    echo "fix-next: Ensure javac and java on PATH resolve to the same JDK 17/21+ installation." >&2
    exit 1
  fi
  if [ -n "$jh_javac_major" ] && [ "$jh_javac_major" -ne "$path_javac_major" ]; then
    echo "ERROR: JAVA_HOME (JDK $jh_javac_major at $JAVA_HOME) mismatches active PATH javac (JDK $path_javac_major at $path_javac)." >&2
    echo "fix-next: Align PATH with JAVA_HOME: export PATH=\"\$JAVA_HOME/bin:\$PATH\"" >&2
    exit 1
  fi
  JDK_MAJOR="$path_javac_major"
  echo "[preflight] JDK verified: javac/java major=$path_javac_major (--release 17 compatible)"
}

JDK_MAJOR=0
validate_jdk_preflight

discover_android_sdk_root() {
  local explicit_sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
  if [ -n "$explicit_sdk" ]; then
    local explicit_posix
    explicit_posix="$(to_posix_path "$explicit_sdk")"
    if [ ! -d "$explicit_posix" ]; then
      echo "ERROR: Configured ANDROID_SDK_ROOT/ANDROID_HOME does not exist: $explicit_sdk" >&2
      echo "fix-next: Set ANDROID_SDK_ROOT to a valid Android SDK directory containing platforms/ and build-tools/." >&2
      exit 1
    fi
    printf '%s\n' "$explicit_posix"
    return 0
  fi

  local candidates=()
  local uname_s
  uname_s="$(uname -s 2>/dev/null || echo unknown)"
  if [ "$IS_WINDOWS" -eq 1 ]; then
    if [ -n "${LOCALAPPDATA:-}" ]; then
      candidates+=("$(to_posix_path "$LOCALAPPDATA")/Android/Sdk")
    fi
    candidates+=("$HOME/AppData/Local/Android/Sdk" "/c/Android/Sdk" "$HOME/Android/Sdk")
  elif [ "$uname_s" = "Darwin" ]; then
    candidates+=("$HOME/Library/Android/sdk" "$HOME/Android/Sdk" "/opt/android-sdk" "/usr/local/lib/android/sdk")
  else
    candidates+=("$HOME/Android/Sdk" "/opt/android-sdk" "/usr/local/lib/android/sdk")
  fi
  candidates+=("/tmp/android-sdk")

  local cand
  for cand in "${candidates[@]}"; do
    [ -n "$cand" ] || continue
    if [ -d "$cand/platforms" ] && [ -d "$cand/build-tools" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done

  for tool_probe in aapt2 sdkmanager; do
    if command -v "$tool_probe" >/dev/null 2>&1; then
      local bin_dir sdk_guess
      bin_dir="$(cd "$(dirname "$(command -v "$tool_probe")")" && pwd)"
      sdk_guess="$(cd "$bin_dir/../.." 2>/dev/null && pwd || true)"
      if [ -n "$sdk_guess" ] && [ -d "$sdk_guess/platforms" ] && [ -d "$sdk_guess/build-tools" ]; then
        printf '%s\n' "$sdk_guess"
        return 0
      fi
    fi
  done

  echo "ERROR: Could not locate Android SDK root (checked ANDROID_SDK_ROOT, ANDROID_HOME, and standard OS paths: ${candidates[*]})." >&2
  echo "fix-next: Install Android SDK (platform android-35+ and build-tools 35.0.0+) and export ANDROID_SDK_ROOT=<sdk-dir>." >&2
  exit 1
}

ANDROID_SDK_ROOT_POSIX="$(discover_android_sdk_root)"
ANDROID_SDK_ROOT="$(to_host_path "$ANDROID_SDK_ROOT_POSIX")"

discover_build_tools_version() {
  if [ -n "${BUILD_TOOLS_VERSION:-}" ]; then
    printf '%s\n' "$BUILD_TOOLS_VERSION"
    return 0
  fi
  "$PYTHON_BIN" - "$(to_host_path "$ANDROID_SDK_ROOT_POSIX/build-tools")" "$IS_WINDOWS" << 'PY'
import pathlib, re, sys

bt_root = pathlib.Path(sys.argv[1])
is_win = sys.argv[2] == "1"
if not bt_root.is_dir():
    sys.exit(1)

def has_tool(d: pathlib.Path, name: str) -> bool:
    if is_win:
        return (d / f"{name}.exe").is_file() or (d / f"{name}.bat").is_file() or (d / name).is_file()
    return (d / name).is_file()

def ver_key(name: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", name)]
    return tuple(nums) if nums else (0,)

candidates = []
for entry in bt_root.iterdir():
    if not entry.is_dir():
        continue
    if all(has_tool(entry, t) for t in ("aapt2", "d8", "zipalign", "apksigner")):
        key = ver_key(entry.name)
        if key >= (35,):
            candidates.append((key, entry.name))

if not candidates:
    sys.exit(2)
candidates.sort(key=lambda item: item[0])
print(candidates[-1][1])
PY
}

discover_platform_version() {
  if [ -n "${PLATFORM_VERSION:-}" ]; then
    printf '%s\n' "$PLATFORM_VERSION"
    return 0
  fi
  "$PYTHON_BIN" - "$(to_host_path "$ANDROID_SDK_ROOT_POSIX/platforms")" << 'PY'
import pathlib, re, sys

plat_root = pathlib.Path(sys.argv[1])
if not plat_root.is_dir():
    sys.exit(1)

candidates = []
for entry in plat_root.iterdir():
    if not entry.is_dir() or not (entry / "android.jar").is_file():
        continue
    m = re.fullmatch(r"android-(\d+)(?:\.(\d+))?", entry.name)
    if not m:
        continue
    major = int(m.group(1))
    minor = int(m.group(2) or 0)
    if major >= 35:
        candidates.append(((major, minor), entry.name))

if not candidates:
    sys.exit(2)
candidates.sort(key=lambda item: item[0])
print(candidates[-1][1])
PY
}

if ! BUILD_TOOLS_VERSION="$(discover_build_tools_version)"; then
  echo "ERROR: No compatible Android Build-Tools (>= 35.0.0 with aapt2/d8/zipalign/apksigner) found under $ANDROID_SDK_ROOT_POSIX/build-tools." >&2
  echo "fix-next: Run 'sdkmanager \"build-tools;35.0.0\"' or set BUILD_TOOLS_VERSION explicitly." >&2
  exit 1
fi

if ! PLATFORM_VERSION="$(discover_platform_version)"; then
  echo "ERROR: No compatible Android SDK Platform (>= android-35 with android.jar) found under $ANDROID_SDK_ROOT_POSIX/platforms." >&2
  echo "fix-next: Run 'sdkmanager \"platforms;android-35\"' or set PLATFORM_VERSION explicitly." >&2
  exit 1
fi

echo "[preflight] Android SDK: root=$ANDROID_SDK_ROOT_POSIX platform=$PLATFORM_VERSION build-tools=$BUILD_TOOLS_VERSION"

AAPT2="$(resolve_sdk_bin "$ANDROID_SDK_ROOT_POSIX/build-tools/$BUILD_TOOLS_VERSION/aapt2")"
D8="$(resolve_sdk_bin "$ANDROID_SDK_ROOT_POSIX/build-tools/$BUILD_TOOLS_VERSION/d8")"
ZIPALIGN="${ZIPALIGN_BIN:-$(command -v zipalign 2>/dev/null || resolve_sdk_bin "$ANDROID_SDK_ROOT_POSIX/build-tools/$BUILD_TOOLS_VERSION/zipalign")}"
APKSIGNER="${APKSIGNER_BIN:-$(command -v apksigner 2>/dev/null || resolve_sdk_bin "$ANDROID_SDK_ROOT_POSIX/build-tools/$BUILD_TOOLS_VERSION/apksigner")}"
ANDROID_JAR="$ANDROID_SDK_ROOT_POSIX/platforms/$PLATFORM_VERSION/android.jar"

# Preflight all required Android SDK binaries up front.
if [ ! -f "$ANDROID_JAR" ]; then
  echo "ERROR: Missing Android platform JAR: $ANDROID_JAR" >&2
  echo "fix-next: Install $PLATFORM_VERSION via sdkmanager \"platforms;$PLATFORM_VERSION\"." >&2
  exit 1
fi
for sdk_tool in "$AAPT2" "$D8" "$ZIPALIGN" "$APKSIGNER"; do
  if [ ! -e "$sdk_tool" ] && ! command -v "$sdk_tool" >/dev/null 2>&1; then
    echo "ERROR: Missing Android Build-Tools binary: $sdk_tool" >&2
    echo "fix-next: Install Build-Tools $BUILD_TOOLS_VERSION via sdkmanager \"build-tools;$BUILD_TOOLS_VERSION\"." >&2
    exit 1
  fi
  if [ "$IS_WINDOWS" -eq 0 ] && [ ! -x "$sdk_tool" ]; then
    echo "ERROR: Non-executable Android Build-Tools binary: $sdk_tool" >&2
    exit 1
  fi
done

discover_protocol_core_jar() {
  local candidate
  for candidate in "$REPO_ROOT"/protocol-core/target/protocol-core-*.jar; do
    [ -f "$candidate" ] || continue
    case "$(basename "$candidate")" in
      *-sources.jar|*-javadoc.jar|*-tests.jar|original-*)
        continue
        ;;
    esac
    printf '%s\n' "$candidate"
    return 0
  done
  return 1
}

run_mvn() {
  local retry_wrapper="$REPO_ROOT/scripts/mvn_retry.sh"
  if [ -f "$retry_wrapper" ]; then
    bash "$retry_wrapper" "$@"
  else
    mvn "$@"
  fi
}

if [ -n "${CHAOSTERM_CORE_CLASSES:-}" ]; then
  if [ ! -e "$CHAOSTERM_CORE_CLASSES" ]; then
    echo "ERROR: Explicit CHAOSTERM_CORE_CLASSES path does not exist: $CHAOSTERM_CORE_CLASSES" >&2
    exit 1
  fi
else
  if ! CHAOSTERM_CORE_CLASSES="$(discover_protocol_core_jar)"; then
    if ! command -v mvn >/dev/null 2>&1; then
      echo "ERROR: protocol-core JAR not found under protocol-core/target/ and 'mvn' is unavailable to build it." >&2
      exit 1
    fi
    echo "[preflight] Building protocol-core JAR via Maven..."
    run_mvn -B -ntp "-Dmaven.repo.local=$(to_host_path "$M2_REPO")" -f "$(to_host_path "$REPO_ROOT/pom.xml")" -pl protocol-core package -DskipTests
    if ! CHAOSTERM_CORE_CLASSES="$(discover_protocol_core_jar)"; then
      echo "ERROR: Failed to locate built protocol-core-*.jar in $REPO_ROOT/protocol-core/target/" >&2
      exit 1
    fi
  fi
fi

BUILD_DIR="$SCRIPT_DIR/build/standalone"
MERGED_MANIFEST="$BUILD_DIR/AndroidManifest.merged.xml"
RES_ZIP="$BUILD_DIR/compiled_res.zip"
GEN_SRC_DIR="$BUILD_DIR/gen"
CLASSES_DIR="$BUILD_DIR/classes"
TEST_CLASSES_DIR="$BUILD_DIR/test-classes"
DEX_DIR="$BUILD_DIR/dex"
UNALIGNED_APK="$BUILD_DIR/chaosterm-android-unaligned.apk"
ALIGNED_APK="$BUILD_DIR/chaosterm-android-aligned.apk"
SIGNED_APK="$BUILD_DIR/chaosterm-android-release-signed.apk"

resolve_canonical_secrets_dir() {
  if [ -n "${XDG_CONFIG_HOME:-}" ]; then
    printf '%s\n' "$(to_posix_path "$XDG_CONFIG_HOME")/chaos-terminal/.chaosterm-secrets"
  elif [ "$IS_WINDOWS" -eq 1 ] && [ -n "${APPDATA:-}" ]; then
    printf '%s\n' "$(to_posix_path "$APPDATA")/chaos-terminal/.chaosterm-secrets"
  else
    printf '%s\n' "$HOME/.config/chaos-terminal/.chaosterm-secrets"
  fi
}

CANONICAL_SECRETS_DIR="$(resolve_canonical_secrets_dir)"
CANONICAL_KEYSTORE="$CANONICAL_SECRETS_DIR/android-release-signing.p12"
CANONICAL_META="$CANONICAL_SECRETS_DIR/android-release-signing.json"
CANONICAL_BACKUP_META="$CANONICAL_SECRETS_DIR/android-release-signing.backup.json"
LEGACY_REPO_KEYSTORE="$REPO_ROOT/.chaosterm-secrets/android-release-signing.p12"
SEALED_LOCK_ASSETS="$SCRIPT_DIR/src/main/assets/chaosterm-lock.properties"
IS_CANONICAL_RELEASE_BUILD=0

KEYSTORE_PATH=""
STORE_PASS="${CHAOSTERM_RELEASE_STORE_PASSWORD:-}"
KEY_PASS="${CHAOSTERM_RELEASE_KEY_PASSWORD:-}"
KEY_ALIAS="${CHAOSTERM_RELEASE_KEY_ALIAS:-}"

verify_keystore_perms_and_backup() {
  local target_ks="$1"
  local target_meta="$2"
  local require_backup="$3"
  "$PYTHON_BIN" - "$(to_host_path "$target_ks")" "$(to_host_path "$target_meta")" "$(to_host_path "$CANONICAL_BACKUP_META")" "$require_backup" "${CHAOSTERM_SKIP_BACKUP_CHECK:-0}" "$IS_WINDOWS" << 'PY'
import hashlib, json, pathlib, stat, sys

ks_path = pathlib.Path(sys.argv[1])
meta_path = pathlib.Path(sys.argv[2])
backup_path = pathlib.Path(sys.argv[3])
require_backup = sys.argv[4] == "1"
skip_backup = sys.argv[5] == "1"
is_win = sys.argv[6] == "1"

if not is_win:
    checks = (ks_path, meta_path) if meta_path.exists() else (ks_path,)
    for p in checks:
        mode = stat.S_IMODE(p.stat().st_mode)
        if mode & 0o077:
            raise SystemExit(f"ERROR: Insecure permissions {oct(mode)} on {p}; run chmod 600 {p}")

if require_backup and not skip_backup:
    if backup_path.is_symlink() or not backup_path.is_file():
        raise SystemExit(
            f"ERROR: Missing keystore backup verification receipt: {backup_path}\n"
            "fix-next: Back up android-release-signing.p12 + android-release-signing.json externally (e.g. Cloud Drive) "
            "and run: python3 scripts/provision_and_lock.py --verify-keystore-backup --backup-dir <DRIVE_DIR> (or --confirm-keystore-backup)"
        )
    backup = json.loads(backup_path.read_text(encoding="utf-8"))
    ks_sha = hashlib.sha256(ks_path.read_bytes()).hexdigest()
    meta_sha = hashlib.sha256(meta_path.read_bytes()).hexdigest() if meta_path.is_file() else ""
    if backup.get("keystore_sha256") != ks_sha or (meta_sha and backup.get("meta_sha256") != meta_sha):
        raise SystemExit(
            f"ERROR: Keystore backup verification receipt ({backup_path}) does not match current keystore/metadata SHA-256.\n"
            "fix-next: Update your external/Drive backup and re-run: python3 scripts/provision_and_lock.py --verify-keystore-backup --backup-dir <DRIVE_DIR>"
        )
PY
}

if [ -n "${CHAOSTERM_RELEASE_STORE_FILE:-}" ]; then
  KEYSTORE_PATH="$(to_posix_path "$CHAOSTERM_RELEASE_STORE_FILE")"
  if [ ! -f "$KEYSTORE_PATH" ] || [ -L "$KEYSTORE_PATH" ]; then
    echo "ERROR: Explicit CHAOSTERM_RELEASE_STORE_FILE does not exist or is a symlink: $CHAOSTERM_RELEASE_STORE_FILE" >&2
    echo "fix-next: Verify CHAOSTERM_RELEASE_STORE_FILE points to a regular PKCS#12 keystore file." >&2
    exit 1
  fi
  if [ -f "$SEALED_LOCK_ASSETS" ] && [ -z "${STORE_PASS:-}" ]; then
    echo "ERROR: CHAOSTERM_RELEASE_STORE_PASSWORD must be set when signing a sealed build via CHAOSTERM_RELEASE_STORE_FILE." >&2
    echo "fix-next: Export CHAOSTERM_RELEASE_STORE_PASSWORD (and CHAOSTERM_RELEASE_KEY_PASSWORD if distinct) or run scripts/provision_and_lock.py." >&2
    exit 1
  fi
  SAME_AS_CANONICAL=0
  if [ -f "$CANONICAL_KEYSTORE" ] && [ "$("$PYTHON_BIN" -c 'import pathlib,sys; print(int(pathlib.Path(sys.argv[1]).resolve() == pathlib.Path(sys.argv[2]).resolve()))' "$(to_host_path "$KEYSTORE_PATH")" "$(to_host_path "$CANONICAL_KEYSTORE")" 2>/dev/null || echo 0)" = "1" ]; then
    SAME_AS_CANONICAL=1
  fi
  verify_keystore_perms_and_backup "$KEYSTORE_PATH" "$CANONICAL_META" "$SAME_AS_CANONICAL"
  IS_CANONICAL_RELEASE_BUILD=1
  STORE_PASS="${STORE_PASS:-chaosterm-quantum-2026}"
  KEY_PASS="${KEY_PASS:-$STORE_PASS}"
  KEY_ALIAS="${KEY_ALIAS:-chaos-terminal}"
elif [ "$ALLOW_EPHEMERAL_DEBUG_KEYSTORE" -eq 1 ]; then
  if [ -f "$SEALED_LOCK_ASSETS" ]; then
    echo "ERROR: Refusing --ephemeral-debug-keystore on a sealed build ($SEALED_LOCK_ASSETS exists)." >&2
    echo "fix-next: Provision and back up the persistent release keystore via scripts/provision_and_lock.py or set CHAOSTERM_RELEASE_STORE_FILE." >&2
    exit 1
  fi
  KEYSTORE_PATH="$BUILD_DIR/chaosterm-build.p12"
  STORE_PASS="${STORE_PASS:-chaosterm-quantum-2026}"
  KEY_PASS="${KEY_PASS:-$STORE_PASS}"
  KEY_ALIAS="${KEY_ALIAS:-chaos-terminal}"
  echo "[signing] WARNING: Explicit --ephemeral-debug-keystore enabled for unsealed template/CI verification build only."
elif [ -e "$CANONICAL_KEYSTORE" ] || [ -L "$CANONICAL_KEYSTORE" ]; then
  if [ -L "$CANONICAL_KEYSTORE" ] || [ ! -f "$CANONICAL_KEYSTORE" ]; then
    echo "ERROR: Canonical release keystore must be a regular non-symlink file: $CANONICAL_KEYSTORE" >&2
    exit 1
  fi
  if [ -L "$CANONICAL_META" ] || [ ! -f "$CANONICAL_META" ]; then
    echo "ERROR: Canonical release keystore exists ($CANONICAL_KEYSTORE), but metadata is missing or symlinked: $CANONICAL_META" >&2
    echo "fix-next: Restore android-release-signing.json from your Drive backup or run provision_and_lock.py." >&2
    exit 1
  fi
  verify_keystore_perms_and_backup "$CANONICAL_KEYSTORE" "$CANONICAL_META" "1"
  KEYSTORE_INFO="$("$PYTHON_BIN" - "$(to_host_path "$CANONICAL_META")" << 'PY'
import json, pathlib, sys

meta_path = pathlib.Path(sys.argv[1])
meta = json.loads(meta_path.read_text(encoding="utf-8"))
pwd = str(meta.get("keystore_password", ""))
alias = str(meta.get("alias", "chaosterm-release"))
if not pwd:
    raise SystemExit(f"ERROR: Missing keystore_password in {meta_path}")
print(alias)
print(pwd)
PY
)"
  KEY_ALIAS="${KEY_ALIAS:-$(printf '%s\n' "$KEYSTORE_INFO" | sed -n '1p')}"
  META_PASS="$(printf '%s\n' "$KEYSTORE_INFO" | sed -n '2p')"
  STORE_PASS="${STORE_PASS:-$META_PASS}"
  KEY_PASS="${KEY_PASS:-$STORE_PASS}"
  KEYSTORE_PATH="$CANONICAL_KEYSTORE"
  IS_CANONICAL_RELEASE_BUILD=1
  echo "[signing] Using persistent canonical release keystore: $KEYSTORE_PATH (alias=$KEY_ALIAS)"
elif [ -e "$LEGACY_REPO_KEYSTORE" ] || [ -L "$LEGACY_REPO_KEYSTORE" ]; then
  echo "ERROR: Found legacy in-repo keystore at $LEGACY_REPO_KEYSTORE while canonical $CANONICAL_KEYSTORE is absent." >&2
  echo "fix-next: Run 'python3 scripts/provision_and_lock.py ...' to migrate .chaosterm-secrets/ into $CANONICAL_SECRETS_DIR (never fall back to an ephemeral release keystore)." >&2
  exit 1
else
  echo "ERROR: No persistent Android release keystore found at $CANONICAL_KEYSTORE and CHAOSTERM_RELEASE_STORE_FILE is unset." >&2
  echo "fix-next: For a real/sealed release APK, run 'python3 scripts/provision_and_lock.py ...' to initialize and back up $CANONICAL_SECRETS_DIR." >&2
  echo "fix-next: For an unsealed template/CI verification APK only, pass '--ephemeral-debug-keystore' explicitly." >&2
  exit 1
fi

"$PYTHON_BIN" -c 'import pathlib, shutil, sys; p = pathlib.Path(sys.argv[1]); shutil.rmtree(p) if p.exists() else None' "$(to_host_path "$BUILD_DIR")"
mkdir -p "$GEN_SRC_DIR" "$CLASSES_DIR" "$DEX_DIR"

# Stage 0600 AndroidManifest.merged.xml inside $BUILD_DIR without mutating tracked src/main/AndroidManifest.xml.
REPO_ROOT_EFFECTIVE="${REPO_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
RELEASE_META_RAW="${CHAOSTERM_RELEASE_META_PATH:-}"
RELEASE_META_TRIMMED="${RELEASE_META_RAW#"${RELEASE_META_RAW%%[![:space:]]*}"}"
RELEASE_META_TRIMMED="${RELEASE_META_TRIMMED%"${RELEASE_META_TRIMMED##*[![:space:]]}"}"
DERIVED_VER_RAW="${CHAOSTERM_DERIVED_VERSION:-}"
DERIVED_VER_TRIMMED="${DERIVED_VER_RAW#"${DERIVED_VER_RAW%%[![:space:]]*}"}"
DERIVED_VER_TRIMMED="${DERIVED_VER_TRIMMED%"${DERIVED_VER_TRIMMED##*[![:space:]]}"}"
if [ "${IS_CANONICAL_RELEASE_BUILD:-0}" -eq 1 ] && [ -z "$DERIVED_VER_TRIMMED" ] && [ -z "$RELEASE_META_TRIMMED" ]; then
  if ! DERIVED_JSON="$("$PYTHON_BIN" "$(to_host_path "$REPO_ROOT_EFFECTIVE/scripts/ct_version.py")" --repo-root "$(to_host_path "$REPO_ROOT_EFFECTIVE")" --derive-from-git)"; then
    echo "ERROR: Canonical release build failed to auto-derive CalVer version via scripts/ct_version.py --derive-from-git." >&2
    echo "fix-next: Run from a full (non-shallow) git checkout, or set CHAOSTERM_DERIVED_VERSION / CHAOSTERM_RELEASE_META_PATH explicitly." >&2
    exit 1
  fi
  if ! DERIVED_VER_TRIMMED="$(printf '%s' "$DERIVED_JSON" | "$PYTHON_BIN" -c '
import json, sys
try:
    d = json.loads(sys.stdin.buffer.read().decode("utf-8", errors="replace"))
except ValueError as exc:
    raise SystemExit(f"ERROR: Invalid JSON from ct_version.py --derive-from-git: {exc}")
if not isinstance(d, dict):
    raise SystemExit("ERROR: Expected JSON object from ct_version.py --derive-from-git.")
v = d.get("version")
if not isinstance(v, str) or not v.strip():
    raise SystemExit("ERROR: Missing non-empty string version from ct_version.py --derive-from-git.")
print(v.strip())
')"; then
    echo "fix-next: Check scripts/ct_version.py --derive-from-git output, or set CHAOSTERM_DERIVED_VERSION explicitly." >&2
    exit 1
  fi
  DERIVED_VER_TRIMMED="${DERIVED_VER_TRIMMED%$'\r'}"
  if [ -z "$DERIVED_VER_TRIMMED" ]; then
    echo "ERROR: Auto-derived CalVer version from scripts/ct_version.py --derive-from-git was empty." >&2
    exit 1
  fi
  export CHAOSTERM_DERIVED_VERSION="$DERIVED_VER_TRIMMED"
  echo "[version] Auto-derived canonical release CalVer: $CHAOSTERM_DERIVED_VERSION"
elif [ -n "$DERIVED_VER_TRIMMED" ]; then
  export CHAOSTERM_DERIVED_VERSION="$DERIVED_VER_TRIMMED"
fi
RELEASE_META_HOST_PATH=""
if [ -n "$RELEASE_META_TRIMMED" ]; then
  RELEASE_META_HOST_PATH="$(to_host_path "$RELEASE_META_TRIMMED")"
fi
"$PYTHON_BIN" - "$(to_host_path "$SCRIPT_DIR/src/main/AndroidManifest.xml")" "$(to_host_path "$SCRIPT_DIR/src/main/assets/chaosterm-lock.properties")" "$(to_host_path "$MERGED_MANIFEST")" "$RELEASE_META_HOST_PATH" "${IS_CANONICAL_RELEASE_BUILD:-0}" "$(to_host_path "$REPO_ROOT_EFFECTIVE")" << 'PY'
import os, pathlib, re, sys

src_manifest = pathlib.Path(sys.argv[1])
lock_props = pathlib.Path(sys.argv[2])
dst_manifest = pathlib.Path(sys.argv[3])

xml = src_manifest.read_text(encoding="utf-8")
oauth_client_id = ""
explicit_redirect_scheme = ""
if lock_props.is_file():
    for raw_line in lock_props.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "!")):
            continue
        if "=" in stripped:
            k, v = stripped.split("=", 1)
        elif ":" in stripped:
            k, v = stripped.split(":", 1)
        else:
            continue
        key_clean = k.strip()
        val_clean = re.sub(r"\\([:=\\])", r"\1", v.strip())
        if key_clean == "OIDC_REDIRECT_SCHEME" or (not explicit_redirect_scheme and key_clean.endswith("_REDIRECT_SCHEME")):
            explicit_redirect_scheme = val_clean
        elif key_clean == "OIDC_CLIENT_ID" or (not oauth_client_id and key_clean.endswith("_OAUTH_CLIENT_ID")):
            oauth_client_id = val_clean

rev_scheme = ""
if explicit_redirect_scheme and explicit_redirect_scheme != "io.shafthq.chaosterm.android":
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9+._-]*", explicit_redirect_scheme):
        raise SystemExit(f"ERROR: Invalid characters in OIDC_REDIRECT_SCHEME: {explicit_redirect_scheme!r}")
    rev_scheme = explicit_redirect_scheme
elif oauth_client_id and not oauth_client_id.startswith(("chaosterm-", "unsealed-", "chaos-terminal-")) and not oauth_client_id.endswith(".example.invalid"):
    labels = oauth_client_id.split(".")
    if len(labels) >= 4 and all(labels):
        for lbl in labels:
            if not re.fullmatch(r"[A-Za-z0-9_-]+", lbl):
                raise SystemExit(f"ERROR: Invalid characters in OIDC_CLIENT_ID label: {lbl!r}")
        candidate_rev = ".".join(reversed(labels))
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9+._-]*", candidate_rev):
            raise SystemExit(f"ERROR: Derived OIDC redirect scheme is invalid: {candidate_rev!r}")
        rev_scheme = candidate_rev

if rev_scheme and rev_scheme not in xml:
    anchor = 'android:scheme="io.shafthq.chaosterm.android" />'
    if anchor not in xml:
        raise SystemExit("ERROR: Expected OAuth scheme anchor missing from AndroidManifest.xml")
    overlay = anchor + f'\n                <data android:path="/oauth2redirect" android:scheme="{rev_scheme}" />'
    xml = xml.replace(anchor, overlay, 1)

if 'android.permission.RECORD_AUDIO' not in xml:
    perm_anchor = '<uses-permission android:name="android.permission.INTERNET" />'
    if perm_anchor not in xml:
        raise SystemExit("ERROR: Expected INTERNET permission anchor missing from AndroidManifest.xml")
    xml = xml.replace(
        perm_anchor,
        perm_anchor + '\n    <uses-permission android:name="android.permission.RECORD_AUDIO" />',
        1,
    )
if 'android:scheme="http"' not in xml:
    https_query = '''        <intent>
            <action android:name="android.intent.action.VIEW" />
            <category android:name="android.intent.category.BROWSABLE" />
            <data android:scheme="https" />
        </intent>'''
    if https_query not in xml:
        raise SystemExit("ERROR: Expected https query anchor missing from AndroidManifest.xml")
    xml = xml.replace(
        https_query,
        https_query
        + '''
        <intent>
            <action android:name="android.intent.action.VIEW" />
            <category android:name="android.intent.category.BROWSABLE" />
            <data android:scheme="http" />
        </intent>''',
        1,
    )
derived_ver = os.environ.get("CHAOSTERM_DERIVED_VERSION", "").strip()
release_meta_arg = sys.argv[4].strip() if len(sys.argv) > 4 else ""
is_canonical = len(sys.argv) > 5 and sys.argv[5].strip() == "1"
if is_canonical and not (release_meta_arg or derived_ver):
    raise SystemExit(
        "ERROR: Canonical release build requires CalVer version stamping "
        "(CHAOSTERM_DERIVED_VERSION or CHAOSTERM_RELEASE_META_PATH)."
    )
if release_meta_arg or derived_ver:
    arg_root = pathlib.Path(sys.argv[6]) if len(sys.argv) > 6 and sys.argv[6].strip() else None
    repo_root = (
        arg_root
        if arg_root is not None and (arg_root / "scripts" / "ct_version.py").is_file()
        else src_manifest.resolve().parents[3]
    )
    scripts_dir = str(repo_root / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import ct_version  # noqa: E402
    if release_meta_arg:
        meta = ct_version.verify_release_meta(pathlib.Path(release_meta_arg))
        norm_ver = str(meta["version"])
        vc = int(meta["android_version_code"])
        if derived_ver:
            ct_version.version_to_android_code(derived_ver)
            norm_derived = derived_ver[1:] if derived_ver.startswith("v") else derived_ver
            if norm_derived != norm_ver:
                raise SystemExit(
                    f"ERROR: CHAOSTERM_DERIVED_VERSION ({derived_ver!r}) conflicts with "
                    f"CHAOSTERM_RELEASE_META_PATH version ({norm_ver!r})."
                )
    else:
        vc = ct_version.version_to_android_code(derived_ver)
        norm_ver = derived_ver[1:] if derived_ver.startswith("v") else derived_ver
    xml, n_code = re.subn(r'android:versionCode="[^"]+"', f'android:versionCode="{vc}"', xml, count=1)
    xml, n_name = re.subn(r'android:versionName="[^"]+"', f'android:versionName="{norm_ver}"', xml, count=1)
    if n_code != 1 or n_name != 1:
        raise SystemExit("ERROR: Expected android:versionCode and android:versionName attributes in AndroidManifest.xml")
if is_canonical:
    vc_match = re.search(r'android:versionCode="([^"]+)"', xml)
    vn_match = re.search(r'android:versionName="([^"]+)"', xml)
    if not vc_match or not vn_match:
        raise SystemExit("ERROR: Missing android:versionCode or android:versionName in staged canonical manifest.")
    stamped_vc_raw = vc_match.group(1)
    stamped_vn = vn_match.group(1)
    if not re.fullmatch(r"[0-9]+", stamped_vc_raw):
        raise SystemExit(f"ERROR: Canonical manifest versionCode is not an ASCII positive integer: {stamped_vc_raw!r}")
    if stamped_vn.startswith("v"):
        raise SystemExit(f"ERROR: Canonical manifest versionName must not have 'v' prefix: {stamped_vn!r}")
    stamped_vc = int(stamped_vc_raw)
    major, _, _ = ct_version.parse_commit_version(stamped_vn)
    if major != ct_version.MAJOR:
        raise SystemExit(
            f"ERROR: Canonical manifest versionName {stamped_vn!r} major {major} != expected {ct_version.MAJOR}."
        )
    if stamped_vc <= ct_version.FALLBACK_VERSION_CODE:
        raise SystemExit(
            f"ERROR: Canonical manifest versionCode {stamped_vc} must be > fallback {ct_version.FALLBACK_VERSION_CODE}."
        )
    if ct_version.version_to_android_code(stamped_vn) != stamped_vc:
        raise SystemExit(
            f"ERROR: Canonical manifest versionCode {stamped_vc} does not match versionName {stamped_vn!r}."
        )

if 'android:host="review"' not in xml:
    activity_anchor = '''            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>'''
    if activity_anchor not in xml:
        raise SystemExit("ERROR: Expected MainActivity launcher filter missing from AndroidManifest.xml")
    xml = xml.replace(
        activity_anchor,
        activity_anchor
        + '''
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="chaosterm" android:host="review" />
            </intent-filter>''',
        1,
    )

old_umask = os.umask(0o077) if os.name != "nt" else None
try:
    fd = os.open(str(dst_manifest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(xml)
        fh.flush()
        os.fsync(fh.fileno())
    if os.name != "nt":
        os.chmod(dst_manifest, 0o600)
finally:
    if old_umask is not None:
        os.umask(old_umask)
PY

echo "[1/7] Compiling Android resources with aapt2..."
"$AAPT2" compile \
  --dir "$(to_host_path "$SCRIPT_DIR/src/main/res")" \
  -o "$(to_host_path "$RES_ZIP")"

echo "[2/7] Linking staged AndroidManifest.merged.xml + resources against API 35..."
AAPT2_LINK_ARGS=(
  -I "$(to_host_path "$ANDROID_JAR")"
  --manifest "$(to_host_path "$MERGED_MANIFEST")"
  --java "$(to_host_path "$GEN_SRC_DIR")"
  --min-sdk-version 29
  --target-sdk-version 35
)
if [ -d "$SCRIPT_DIR/src/main/assets" ]; then
  AAPT2_LINK_ARGS+=(-A "$(to_host_path "$SCRIPT_DIR/src/main/assets")")
fi
"$AAPT2" link \
  "${AAPT2_LINK_ARGS[@]}" \
  -o "$(to_host_path "$UNALIGNED_APK")" \
  "$(to_host_path "$RES_ZIP")"

# Post-link canonical CalVer sanity check (fails closed if versionCode <= 31 or versionName is non-CalVer).
if [ "${IS_CANONICAL_RELEASE_BUILD:-0}" -eq 1 ]; then
  REPO_ROOT_EFFECTIVE="${REPO_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
  "$AAPT2" dump badging "$(to_host_path "$UNALIGNED_APK")" | "$PYTHON_BIN" -c '
import re, sys

scripts_dir = sys.argv[1]
badging = sys.stdin.buffer.read().decode("utf-8", errors="replace")
if scripts_dir not in sys.path:
    sys.path.insert(0, scripts_dir)
import ct_version  # noqa: E402

pkg_line = next((ln for ln in badging.splitlines() if ln.startswith("package:")), "")
vc_m = re.search(r"versionCode='\''([^'\'']+)'\''", pkg_line)
vn_m = re.search(r"versionName='\''([^'\'']+)'\''", pkg_line)
if not vc_m or not vn_m:
    raise SystemExit("ERROR: Post-link badging missing versionCode or versionName for canonical release APK.")
vc_raw, vn = vc_m.group(1), vn_m.group(1)
if not re.fullmatch(r"[0-9]+", vc_raw):
    raise SystemExit(f"ERROR: Post-link APK versionCode is not an ASCII positive integer: {vc_raw!r}")
if vn.startswith("v"):
    raise SystemExit(f"ERROR: Post-link APK versionName must not have v prefix: {vn!r}")
vc = int(vc_raw)
major, _, _ = ct_version.parse_commit_version(vn)
if major != ct_version.MAJOR:
    raise SystemExit(
        f"ERROR: Post-link APK versionName {vn!r} major {major} != expected {ct_version.MAJOR}."
    )
if vc <= ct_version.FALLBACK_VERSION_CODE:
    raise SystemExit(
        f"ERROR: Post-link APK versionCode {vc} must be > fallback {ct_version.FALLBACK_VERSION_CODE}."
    )
expected_vc = ct_version.version_to_android_code(vn)
if vc != expected_vc:
    raise SystemExit(
        f"ERROR: Post-link APK versionCode {vc} != expected {expected_vc} for versionName {vn!r}."
    )
print(f"[verify] Canonical APK CalVer verified post-link: versionName={vn} versionCode={vc}")
' "$(to_host_path "$REPO_ROOT_EFFECTIVE/scripts")"
fi

echo "[3/7] Compiling Java 17 sources against android.jar (API 35)..."
write_javac_argfile() {
  local out_file="$1"
  shift
  : > "$out_file"
  local src host_src
  for src in "$@"; do
    host_src="$(to_host_path "$src")"
    host_src="${host_src//\\/\\\\}"
    host_src="${host_src//\"/\\\"}"
    printf '"%s"\n' "$host_src" >> "$out_file"
  done
}

pack_classes_jar() {
  local classes_dir="$1"
  local out_jar="$2"
  "$PYTHON_BIN" -c '
import os, pathlib, sys, zipfile
src_dir, out_jar = sys.argv[1], sys.argv[2]
pathlib.Path(out_jar).unlink(missing_ok=True)
entries = []
for root, _, files in os.walk(src_dir):
    for name in files:
        if name.endswith(".class"):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, src_dir).replace(os.sep, "/")
            entries.append((rel, full))
entries.sort(key=lambda item: item[0])
with zipfile.ZipFile(out_jar, "w", compression=zipfile.ZIP_STORED) as zf:
    for rel, full in entries:
        info = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
        with open(full, "rb") as fh:
            zf.writestr(info, fh.read())
' "$(to_host_path "$classes_dir")" "$(to_host_path "$out_jar")"
}

JAVA_SOURCES=()
while IFS= read -r -d '' file; do
  JAVA_SOURCES+=("$file")
done < <(find "$GEN_SRC_DIR" "$SCRIPT_DIR/src/main/java" -name "*.java" -print0 | sort -z)

JAVA_ARGFILE="$BUILD_DIR/java-sources.argfile"
write_javac_argfile "$JAVA_ARGFILE" "${JAVA_SOURCES[@]}"

CLASSPATH="$(to_host_path "$ANDROID_JAR")${CP_SEP}$(to_host_path "$CHAOSTERM_CORE_CLASSES")"

javac \
  --release 17 \
  -encoding UTF-8 \
  -Xlint:all,-serial \
  -Werror \
  -cp "$CLASSPATH" \
  -d "$(to_host_path "$CLASSES_DIR")" \
  "@$(to_host_path "$JAVA_ARGFILE")"

if [ "$RUN_JVM_TESTS" -eq 1 ]; then
  TEST_SRC_ROOT="$SCRIPT_DIR/src/test/java"
  TEST_SOURCES=()
  if [ -d "$TEST_SRC_ROOT" ]; then
    while IFS= read -r -d '' tfile; do
      TEST_SOURCES+=("$tfile")
    done < <(find "$TEST_SRC_ROOT" -name "*.java" -print0 | sort -z)
  fi

  if [ "${#TEST_SOURCES[@]}" -eq 0 ]; then
    echo "[jvm-tests] No Android JVM test sources found under src/test/java; skipping."
  else
    echo "[jvm-tests] Compiling & executing pure-JVM Android TestNG suite (${#TEST_SOURCES[@]} source file(s))..."
    pick_latest_jar() {
      local prefix="$1"
      shift
      local host_roots=()
      local raw_root=""
      for raw_root in "$@"; do
        host_roots+=("$(to_host_path "$raw_root")")
      done
      if [ "${#host_roots[@]}" -eq 0 ]; then
        return 0
      fi
      local picked=""
      picked="$("$PYTHON_BIN" - "$prefix" "${host_roots[@]}" << 'PY'
import pathlib, re, sys
prefix = sys.argv[1]
ver_re = re.compile(r"(\d+(?:\.\d+)*)(?:[.-](.+))?")
matches = []
for raw_root in sys.argv[2:]:
    root = pathlib.Path(raw_root)
    if not root.is_dir():
        continue
    for p in root.rglob(f"{prefix}-*.jar"):
        if (
            not p.is_file()
            or p.name.startswith("original-")
            or p.name.endswith(("-sources.jar", "-javadoc.jar", "-tests.jar"))
        ):
            continue
        m = ver_re.fullmatch(p.stem[len(prefix) + 1:])
        if not m:
            continue
        nums = tuple(int(x) for x in m.group(1).split("."))
        qualifier = m.group(2)
        is_ga = 1 if not qualifier else 0
        matches.append((is_ga, nums, (qualifier or "").lower(), str(p)))
if matches:
    matches.sort()
    print(matches[-1][3])
PY
      )"
      picked="${picked%$'\r'}"
      if [ -n "$picked" ]; then
        printf '%s\n' "$picked"
      fi
    }

    pick_pom_property() {
      local prop_name="$1"
      local pom_host
      pom_host="$(to_host_path "$REPO_ROOT/pom.xml")"
      local val=""
      val="$("$PYTHON_BIN" - "$pom_host" "$prop_name" << 'PY'
import sys, xml.etree.ElementTree as ET
pom_path, prop_name = sys.argv[1], sys.argv[2]
try:
    root = ET.parse(pom_path).getroot()
except OSError:
    sys.exit(0)
for elem in root:
    tag = elem.tag.split("}", 1)[-1]
    if tag == "properties":
        for child in elem:
            if child.tag.split("}", 1)[-1] == prop_name and child.text and child.text.strip():
                print(child.text.strip())
                sys.exit(0)
PY
      )"
      val="${val%$'\r'}"
      if [ -n "$val" ]; then
        printf '%s\n' "$val"
      fi
    }

    pick_pinned_jar() {
      local prefix="$1"
      local version="$2"
      shift 2
      [ -n "$version" ] || return 0
      local raw_root=""
      for raw_root in "$@"; do
        local cand="${raw_root}/${version}/${prefix}-${version}.jar"
        local cand_posix
        cand_posix="$(to_posix_path "$cand")"
        if [ -f "$cand_posix" ]; then
          to_host_path "$cand_posix"
          return 0
        fi
      done
    }

    PINNED_TESTNG_VERSION="$(pick_pom_property testng.version || true)"
    PINNED_ASSERTJ_VERSION="$(pick_pom_property assertj.version || true)"
    if [ -n "$PINNED_TESTNG_VERSION" ]; then
      TESTNG_JAR="$(pick_pinned_jar testng "$PINNED_TESTNG_VERSION" "$M2_REPO/org/testng/testng" || true)"
    else
      TESTNG_JAR="$(pick_latest_jar testng "$M2_REPO/org/testng/testng" || true)"
    fi
    if [ -n "$PINNED_ASSERTJ_VERSION" ]; then
      ASSERTJ_JAR="$(pick_pinned_jar assertj-core "$PINNED_ASSERTJ_VERSION" "$M2_REPO/org/assertj/assertj-core" || true)"
    else
      ASSERTJ_JAR="$(pick_latest_jar assertj-core "$M2_REPO/org/assertj/assertj-core" || true)"
    fi
    if { [ -z "$TESTNG_JAR" ] || [ -z "$ASSERTJ_JAR" ]; } && command -v mvn >/dev/null 2>&1; then
      MVN_TEST_LOG="$BUILD_DIR/mvn-test-compile.log"
      if ! run_mvn -B -ntp "-Dmaven.repo.local=$(to_host_path "$M2_REPO")" -f "$(to_host_path "$REPO_ROOT/pom.xml")" -pl protocol-core test-compile >"$MVN_TEST_LOG" 2>&1; then
        cat "$MVN_TEST_LOG" >&2
        exit 1
      fi
      if [ -n "$PINNED_TESTNG_VERSION" ]; then
        TESTNG_JAR="$(pick_pinned_jar testng "$PINNED_TESTNG_VERSION" "$M2_REPO/org/testng/testng" || true)"
      else
        TESTNG_JAR="$(pick_latest_jar testng "$M2_REPO/org/testng/testng" || true)"
      fi
      if [ -n "$PINNED_ASSERTJ_VERSION" ]; then
        ASSERTJ_JAR="$(pick_pinned_jar assertj-core "$PINNED_ASSERTJ_VERSION" "$M2_REPO/org/assertj/assertj-core" || true)"
      else
        ASSERTJ_JAR="$(pick_latest_jar assertj-core "$M2_REPO/org/assertj/assertj-core" || true)"
      fi
    fi
    if [ -z "$TESTNG_JAR" ]; then
      if [ -n "$PINNED_TESTNG_VERSION" ]; then
        echo "ERROR: Could not locate pinned TestNG JAR testng-${PINNED_TESTNG_VERSION}.jar under $M2_REPO for --run-jvm-tests." >&2
      else
        echo "ERROR: Could not locate TestNG JAR under $M2_REPO for --run-jvm-tests." >&2
      fi
      exit 1
    fi
    if [ -z "$ASSERTJ_JAR" ]; then
      if [ -n "$PINNED_ASSERTJ_VERSION" ]; then
        echo "ERROR: Could not locate pinned AssertJ JAR assertj-core-${PINNED_ASSERTJ_VERSION}.jar under $M2_REPO for --run-jvm-tests." >&2
      else
        echo "ERROR: Could not locate AssertJ JAR under $M2_REPO for --run-jvm-tests." >&2
      fi
      exit 1
    fi
    JCOMMANDER_JAR="$(pick_latest_jar jcommander "$M2_REPO/org/jcommander/jcommander" "$M2_REPO/com/beust/jcommander" || true)"
    PINNED_SLF4J_VERSION="$(pick_pom_property slf4j.version || true)"
    if [ -n "$PINNED_SLF4J_VERSION" ]; then
      SLF4J_API_JAR="$(pick_pinned_jar slf4j-api "$PINNED_SLF4J_VERSION" "$M2_REPO/org/slf4j/slf4j-api" || true)"
      SLF4J_SIMPLE_JAR="$(pick_pinned_jar slf4j-simple "$PINNED_SLF4J_VERSION" "$M2_REPO/org/slf4j/slf4j-simple" || true)"
      if [ -z "$SLF4J_API_JAR" ]; then
        SLF4J_API_JAR="$(pick_latest_jar slf4j-api "$M2_REPO/org/slf4j/slf4j-api" || true)"
        if [ -n "$SLF4J_API_JAR" ]; then
          SLF4J_API_BASENAME="$(basename "$(to_posix_path "$SLF4J_API_JAR")")"
          SLF4J_FALLBACK_VER="${SLF4J_API_BASENAME#slf4j-api-}"
          SLF4J_FALLBACK_VER="${SLF4J_FALLBACK_VER%.jar}"
          SLF4J_SIMPLE_JAR="$(pick_pinned_jar slf4j-simple "$SLF4J_FALLBACK_VER" "$M2_REPO/org/slf4j/slf4j-simple" || true)"
        else
          SLF4J_SIMPLE_JAR=""
        fi
      fi
    else
      SLF4J_API_JAR="$(pick_latest_jar slf4j-api "$M2_REPO/org/slf4j/slf4j-api" || true)"
      SLF4J_SIMPLE_JAR="$(pick_latest_jar slf4j-simple "$M2_REPO/org/slf4j/slf4j-simple" || true)"
    fi
    JQUERY_JAR="$(pick_latest_jar jquery "$M2_REPO/org/webjars/jquery" || true)"
    BYTE_BUDDY_JAR="$(pick_latest_jar byte-buddy "$M2_REPO/net/bytebuddy/byte-buddy" || true)"
    JSPECIFY_JAR="$(pick_latest_jar jspecify "$M2_REPO/org/jspecify/jspecify" || true)"

    TEST_CP="$(to_host_path "$CLASSES_DIR")${CP_SEP}$(to_host_path "$CHAOSTERM_CORE_CLASSES")${CP_SEP}$(to_host_path "$ANDROID_JAR")${CP_SEP}$(to_host_path "$TESTNG_JAR")${CP_SEP}$(to_host_path "$ASSERTJ_JAR")"
    for extra_jar in "$JCOMMANDER_JAR" "$SLF4J_API_JAR" "$SLF4J_SIMPLE_JAR" "$JQUERY_JAR" "$BYTE_BUDDY_JAR" "$JSPECIFY_JAR"; do
      if [ -n "$extra_jar" ]; then
        extra_jar_posix="$(to_posix_path "$extra_jar")"
        if [ -f "$extra_jar_posix" ]; then
          TEST_CP="${TEST_CP}${CP_SEP}$(to_host_path "$extra_jar")"
        fi
      fi
    done

    mkdir -p "$TEST_CLASSES_DIR"
    TEST_ARGFILE="$BUILD_DIR/test-sources.argfile"
    write_javac_argfile "$TEST_ARGFILE" "${TEST_SOURCES[@]}"
    javac \
      --release 17 \
      -encoding UTF-8 \
      -Xlint:all,-serial \
      -Werror \
      -cp "$TEST_CP" \
      -d "$(to_host_path "$TEST_CLASSES_DIR")" \
      "@$(to_host_path "$TEST_ARGFILE")"

    TEST_CLASSES=()
    while IFS= read -r fqcn; do
      fqcn="${fqcn%$'\r'}"
      [ -n "$fqcn" ] && TEST_CLASSES+=("$fqcn")
    done < <(
      "$PYTHON_BIN" - "$(to_host_path "$TEST_SRC_ROOT")" << 'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
for jf in sorted(root.rglob("*Test.java")):
    rel = jf.relative_to(root).with_suffix("")
    print(".".join(rel.parts))
PY
    )

    if [ "${#TEST_CLASSES[@]}" -eq 0 ]; then
      echo "ERROR: Zero *Test.java classes discovered under $TEST_SRC_ROOT." >&2
      exit 1
    fi

    java -ea \
      -cp "$(to_host_path "$TEST_CLASSES_DIR")${CP_SEP}${TEST_CP}" \
      org.testng.TestNG \
      -d "$(to_host_path "$BUILD_DIR/testng-reports")" \
      -testclass "$(IFS=,; echo "${TEST_CLASSES[*]}")"
  fi
fi

echo "[4/7] Dexing Java 17 bytecode with d8 (--min-api 29)..."
APP_CLASSES_JAR="$BUILD_DIR/app-classes.jar"
pack_classes_jar "$CLASSES_DIR" "$APP_CLASSES_JAR"
D8_INPUTS=("$(to_host_path "$APP_CLASSES_JAR")")

if [ -f "$CHAOSTERM_CORE_CLASSES" ]; then
  D8_INPUTS+=("$(to_host_path "$CHAOSTERM_CORE_CLASSES")")
elif [ -d "$CHAOSTERM_CORE_CLASSES" ]; then
  CORE_CLASSES_JAR="$BUILD_DIR/core-classes.jar"
  pack_classes_jar "$CHAOSTERM_CORE_CLASSES" "$CORE_CLASSES_JAR"
  D8_INPUTS+=("$(to_host_path "$CORE_CLASSES_JAR")")
fi

"$D8" \
  --release \
  --min-api 29 \
  --lib "$(to_host_path "$ANDROID_JAR")" \
  --output "$(to_host_path "$DEX_DIR")" \
  "${D8_INPUTS[@]}"

echo "[5/7] Packaging classes.dex into APK (reproducible 1980-01-01 timestamps)..."
"$PYTHON_BIN" - "$(to_host_path "$DEX_DIR")" "$(to_host_path "$UNALIGNED_APK")" << 'PY'
import pathlib, sys, zipfile
dex_dir = pathlib.Path(sys.argv[1])
apk_path = pathlib.Path(sys.argv[2])
dex_files = sorted(p for p in dex_dir.glob("classes*.dex") if p.is_file())
if not dex_files:
    print(f"ERROR: No classes*.dex files emitted under {dex_dir}.", file=sys.stderr)
    sys.exit(1)
with zipfile.ZipFile(apk_path, "a", compression=zipfile.ZIP_STORED) as zf:
    existing = set(zf.namelist())
    for dex in dex_files:
        if dex.name in existing:
            print(f"ERROR: Duplicate APK entry '{dex.name}' already exists in {apk_path}.", file=sys.stderr)
            sys.exit(1)
        info = zipfile.ZipInfo(dex.name, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_STORED
        info.create_system = 0
        info.external_attr = 0o644 << 16
        zf.writestr(info, dex.read_bytes())
        existing.add(dex.name)
PY

echo "[6/7] Page-aligning APK (4-byte / page alignment) with zipalign..."
"$ZIPALIGN" -p 4 "$(to_host_path "$UNALIGNED_APK")" "$(to_host_path "$ALIGNED_APK")"
"$ZIPALIGN" -c -v 4 "$(to_host_path "$ALIGNED_APK")" >/dev/null

echo "[7/7] Signing APK (v2 + v3 schemes via env: secrets) & verifying with apksigner..."
if [ ! -f "$KEYSTORE_PATH" ]; then
  (
    umask 077
    CHAOSTERM_BUILD_KS_PASS="$STORE_PASS" \
    CHAOSTERM_BUILD_KEY_PASS="$KEY_PASS" \
    keytool -genkeypair \
      -keystore "$(to_host_path "$KEYSTORE_PATH")" \
      -storetype PKCS12 \
      -storepass:env CHAOSTERM_BUILD_KS_PASS \
      -keypass:env CHAOSTERM_BUILD_KEY_PASS \
      -alias "$KEY_ALIAS" \
      -keyalg EC \
      -keysize 256 \
      -sigalg SHA256withECDSA \
      -validity 3650 \
      -dname "CN=ChaosTerminal Build Signer, OU=MobileSecurity, O=Automatest" >/dev/null 2>&1
  )
fi

run_apksigner() {
  if [ "${JDK_MAJOR:-0}" -ge 24 ]; then
    local apksigner_resolved apksigner_real apksigner_dir apksigner_jar
    case "$APKSIGNER" in
      */*|*\\*) apksigner_resolved="$(to_posix_path "$APKSIGNER")" ;;
      *) apksigner_resolved="$(command -v -- "$APKSIGNER" 2>/dev/null || true)" ;;
    esac
    apksigner_real=""
    if [ -n "$apksigner_resolved" ]; then
      apksigner_real="$(
        "$PYTHON_BIN" -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' \
          "$(to_host_path "$apksigner_resolved")" 2>/dev/null || printf '%s' "$apksigner_resolved"
      )"
      apksigner_real="$(to_posix_path "$apksigner_real")"
      if [ "${IS_WINDOWS:-0}" -eq 1 ]; then
        apksigner_real="${apksigner_real//\\//}"
      fi
      case "$apksigner_real" in
        */*) ;;
        *) apksigner_real="" ;;
      esac
    fi
    apksigner_jar=""
    if [ -n "$apksigner_real" ]; then
      apksigner_dir="$(dirname -- "$apksigner_real")"
      if [ -f "$apksigner_dir/lib/apksigner.jar" ]; then
        apksigner_jar="$apksigner_dir/lib/apksigner.jar"
      elif [ -f "$apksigner_dir/apksigner.jar" ]; then
        apksigner_jar="$apksigner_dir/apksigner.jar"
      fi
    fi
    if [ -n "$apksigner_jar" ]; then
      # Invoke apksigner.jar directly so --enable-native-access=ALL-UNNAMED avoids the
      # AOSP wrapper's -J-- double-hyphen bug and Windows apksigner.bat '=' splitting.
      java -Xmx1024M --enable-native-access=ALL-UNNAMED -jar "$(to_host_path "$apksigner_jar")" "$@"
      return
    fi
    "$APKSIGNER" -J-enable-native-access=ALL-UNNAMED "$@"
    return
  fi
  "$APKSIGNER" "$@"
}

CHAOSTERM_BUILD_KS_PASS="$STORE_PASS" \
CHAOSTERM_BUILD_KEY_PASS="$KEY_PASS" \
run_apksigner sign \
  --ks "$(to_host_path "$KEYSTORE_PATH")" \
  --ks-pass env:CHAOSTERM_BUILD_KS_PASS \
  --key-pass env:CHAOSTERM_BUILD_KEY_PASS \
  --ks-key-alias "$KEY_ALIAS" \
  --v1-signing-enabled false \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out "$(to_host_path "$SIGNED_APK")" \
  "$(to_host_path "$ALIGNED_APK")"

run_apksigner verify --verbose --print-certs "$(to_host_path "$SIGNED_APK")"
APK_BYTES="$(wc -c < "$SIGNED_APK" | tr -d '[:space:]')"
echo "=== BUILD SUCCEEDED: $SIGNED_APK (${APK_BYTES} bytes) ==="
