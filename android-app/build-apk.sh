#!/usr/bin/env bash
# Deterministic zero-Gradle / zero-AAR standalone Android API 35 APK builder for io.shafthq.chaosterm.android (ChaosTerminal).
# Pipeline: stage 0600 AndroidManifest.merged.xml -> aapt2 compile -> aapt2 link -> javac --release 17 -> d8 --min-api 29 -> zip -X -> zipalign -> apksigner (env: secrets, RETRO-CARBON-16)
set -euo pipefail

RUN_JVM_TESTS=0
for arg in "$@"; do
  case "$arg" in
    --run-jvm-tests)
      RUN_JVM_TESTS=1
      ;;
    -h|--help)
      echo "Usage: bash android-app/build-apk.sh [--run-jvm-tests]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$arg'. Usage: bash android-app/build-apk.sh [--run-jvm-tests]" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/tmp/android-sdk}}"
BUILD_TOOLS_VERSION="${BUILD_TOOLS_VERSION:-35.0.0}"
PLATFORM_VERSION="${PLATFORM_VERSION:-android-35}"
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
    cygpath -w "$p"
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
  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import sys; assert sys.version_info >= (3, 10)" >/dev/null 2>&1; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

PYTHON_BIN="${PYTHON_BIN:-$(resolve_python_bin || true)}"

AAPT2="$(resolve_sdk_bin "$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/aapt2")"
D8="$(resolve_sdk_bin "$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/d8")"
ZIPALIGN="${ZIPALIGN_BIN:-$(command -v zipalign 2>/dev/null || resolve_sdk_bin "$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/zipalign")}"
APKSIGNER="${APKSIGNER_BIN:-$(command -v apksigner 2>/dev/null || resolve_sdk_bin "$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/apksigner")}"
ANDROID_JAR="$ANDROID_SDK_ROOT/platforms/$PLATFORM_VERSION/android.jar"

# Preflight all required Android SDK & JDK binaries up front.
if [ ! -f "$ANDROID_JAR" ]; then
  echo "ERROR: Missing Android platform JAR: $ANDROID_JAR" >&2
  exit 1
fi
for sdk_tool in "$AAPT2" "$D8" "$ZIPALIGN" "$APKSIGNER"; do
  if [ ! -e "$sdk_tool" ] && ! command -v "$sdk_tool" >/dev/null 2>&1; then
    echo "ERROR: Missing Android Build-Tools binary: $sdk_tool" >&2
    exit 1
  fi
  if [ "$IS_WINDOWS" -eq 0 ] && [ ! -x "$sdk_tool" ]; then
    echo "ERROR: Non-executable Android Build-Tools binary: $sdk_tool" >&2
    exit 1
  fi
done
for host_tool in javac java keytool; do
  if ! command -v "$host_tool" >/dev/null 2>&1; then
    echo "ERROR: Required build tool '$host_tool' is not installed on PATH." >&2
    exit 1
  fi
done
if [ -z "$PYTHON_BIN" ] || ! "$PYTHON_BIN" -c "import sys; assert sys.version_info >= (3, 10)" >/dev/null 2>&1; then
  echo "ERROR: Required Python 3.10+ interpreter not found on PATH." >&2
  exit 1
fi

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
    mvn -B -ntp "-Dmaven.repo.local=$(to_host_path "$M2_REPO")" -f "$(to_host_path "$REPO_ROOT/pom.xml")" -pl protocol-core package -DskipTests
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
KEYSTORE_PATH="${CHAOSTERM_RELEASE_STORE_FILE:-$BUILD_DIR/chaosterm-build.p12}"
STORE_PASS="${CHAOSTERM_RELEASE_STORE_PASSWORD:-chaosterm-quantum-2026}"
KEY_PASS="${CHAOSTERM_RELEASE_KEY_PASSWORD:-$STORE_PASS}"
KEY_ALIAS="${CHAOSTERM_RELEASE_KEY_ALIAS:-chaos-terminal}"

"$PYTHON_BIN" -c 'import pathlib, shutil, sys; p = pathlib.Path(sys.argv[1]); shutil.rmtree(p) if p.exists() else None' "$(to_host_path "$BUILD_DIR")"
mkdir -p "$GEN_SRC_DIR" "$CLASSES_DIR" "$DEX_DIR" "$SCRIPT_DIR/src/main/assets"

# Stage 0600 AndroidManifest.merged.xml inside $BUILD_DIR without mutating tracked src/main/AndroidManifest.xml.
"$PYTHON_BIN" - "$(to_host_path "$SCRIPT_DIR/src/main/AndroidManifest.xml")" "$(to_host_path "$SCRIPT_DIR/src/main/assets/chaosterm-lock.properties")" "$(to_host_path "$MERGED_MANIFEST")" << 'PY'
import os, pathlib, re, sys

src_manifest = pathlib.Path(sys.argv[1])
lock_props = pathlib.Path(sys.argv[2])
dst_manifest = pathlib.Path(sys.argv[3])

xml = src_manifest.read_text(encoding="utf-8")
oauth_client_id = ""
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
        if k.strip() == "GOOGLE_OAUTH_CLIENT_ID":
            oauth_client_id = v.strip().replace("\\:", ":").replace("\\=", "=").replace("\\\\", "\\")
            break

suffix = ".apps.googleusercontent.com"
if oauth_client_id.endswith(suffix):
    prefix = oauth_client_id[: -len(suffix)]
    if prefix and not prefix.startswith(("chaosterm-", "unsealed-")):
        if not re.fullmatch(r"[A-Za-z0-9._-]+", prefix):
            raise SystemExit(f"ERROR: Invalid characters in GOOGLE_OAUTH_CLIENT_ID prefix: {prefix!r}")
        rev_scheme = f"com.googleusercontent.apps.{prefix}"
        if rev_scheme not in xml:
            anchor = 'android:scheme="io.shafthq.chaosterm.android" />'
            if anchor not in xml:
                raise SystemExit("ERROR: Expected OAuth scheme anchor missing from AndroidManifest.xml")
            overlay = anchor + f'\n                <data android:path="/oauth2redirect" android:scheme="{rev_scheme}" />'
            xml = xml.replace(anchor, overlay, 1)

old_umask = os.umask(0o077)
try:
    fd = os.open(str(dst_manifest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(xml)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(dst_manifest, 0o600)
finally:
    os.umask(old_umask)
PY

echo "[1/7] Compiling Android resources with aapt2..."
"$AAPT2" compile \
  --dir "$(to_host_path "$SCRIPT_DIR/src/main/res")" \
  -o "$(to_host_path "$RES_ZIP")"

echo "[2/7] Linking staged AndroidManifest.merged.xml + resources against API 35..."
"$AAPT2" link \
  -I "$(to_host_path "$ANDROID_JAR")" \
  --manifest "$(to_host_path "$MERGED_MANIFEST")" \
  --java "$(to_host_path "$GEN_SRC_DIR")" \
  --min-sdk-version 29 \
  --target-sdk-version 35 \
  -A "$(to_host_path "$SCRIPT_DIR/src/main/assets")" \
  -o "$(to_host_path "$UNALIGNED_APK")" \
  "$(to_host_path "$RES_ZIP")"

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
    TESTNG_JAR="$(find "$M2_REPO/org/testng/testng" -name "testng-*.jar" ! -name "*-sources.jar" ! -name "*-javadoc.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
    if [ -z "$TESTNG_JAR" ] && command -v mvn >/dev/null 2>&1; then
      mvn -B -ntp "-Dmaven.repo.local=$(to_host_path "$M2_REPO")" -f "$(to_host_path "$REPO_ROOT/pom.xml")" -pl protocol-core test-compile >/dev/null
      TESTNG_JAR="$(find "$M2_REPO/org/testng/testng" -name "testng-*.jar" ! -name "*-sources.jar" ! -name "*-javadoc.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
    fi
    if [ -z "$TESTNG_JAR" ]; then
      echo "ERROR: Could not locate TestNG JAR under $M2_REPO for --run-jvm-tests." >&2
      exit 1
    fi
    JCOMMANDER_JAR="$(find "$M2_REPO/org/jcommander/jcommander" "$M2_REPO/com/beust/jcommander" -name "jcommander-*.jar" ! -name "*-sources.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
    SLF4J_API_JAR="$(find "$M2_REPO/org/slf4j/slf4j-api" -name "slf4j-api-*.jar" ! -name "*-sources.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
    SLF4J_SIMPLE_JAR="$(find "$M2_REPO/org/slf4j/slf4j-simple" -name "slf4j-simple-*.jar" ! -name "*-sources.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
    JQUERY_JAR="$(find "$M2_REPO/org/webjars/jquery" -name "jquery-*.jar" ! -name "*-sources.jar" 2>/dev/null | sort -V | tail -n 1 || true)"

    TEST_CP="$(to_host_path "$CLASSES_DIR")${CP_SEP}$(to_host_path "$CHAOSTERM_CORE_CLASSES")${CP_SEP}$(to_host_path "$ANDROID_JAR")${CP_SEP}$(to_host_path "$TESTNG_JAR")"
    for extra_jar in "$JCOMMANDER_JAR" "$SLF4J_API_JAR" "$SLF4J_SIMPLE_JAR" "$JQUERY_JAR"; do
      if [ -n "$extra_jar" ] && [ -f "$extra_jar" ]; then
        TEST_CP="${TEST_CP}${CP_SEP}$(to_host_path "$extra_jar")"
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

echo "[5/7] Packaging classes.dex into APK (reproducible zip -X / python zipfile)..."
if [ "$IS_WINDOWS" -eq 0 ] && command -v zip >/dev/null 2>&1; then
  (cd "$DEX_DIR" && TZ=UTC zip -q -X -0 -u "$UNALIGNED_APK" classes*.dex)
else
  "$PYTHON_BIN" - "$(to_host_path "$DEX_DIR")" "$(to_host_path "$UNALIGNED_APK")" << 'PY'
import pathlib, sys, zipfile
dex_dir = pathlib.Path(sys.argv[1])
apk_path = pathlib.Path(sys.argv[2])
with zipfile.ZipFile(apk_path, "a", compression=zipfile.ZIP_STORED) as zf:
    for dex in sorted(dex_dir.glob("classes*.dex")):
        info = zipfile.ZipInfo(dex.name, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_STORED
        zf.writestr(info, dex.read_bytes())
PY
fi

echo "[6/7] Page-aligning APK (4-byte / page alignment) with zipalign..."
"$ZIPALIGN" -f -p 4 "$(to_host_path "$UNALIGNED_APK")" "$(to_host_path "$ALIGNED_APK")"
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

CHAOSTERM_BUILD_KS_PASS="$STORE_PASS" \
CHAOSTERM_BUILD_KEY_PASS="$KEY_PASS" \
"$APKSIGNER" sign \
  --ks "$(to_host_path "$KEYSTORE_PATH")" \
  --ks-pass env:CHAOSTERM_BUILD_KS_PASS \
  --key-pass env:CHAOSTERM_BUILD_KEY_PASS \
  --ks-key-alias "$KEY_ALIAS" \
  --v1-signing-enabled false \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out "$(to_host_path "$SIGNED_APK")" \
  "$(to_host_path "$ALIGNED_APK")"

"$APKSIGNER" verify --verbose --print-certs "$(to_host_path "$SIGNED_APK")"
APK_BYTES="$(wc -c < "$SIGNED_APK" | tr -d '[:space:]')"
echo "=== BUILD SUCCEEDED: $SIGNED_APK (${APK_BYTES} bytes) ==="
