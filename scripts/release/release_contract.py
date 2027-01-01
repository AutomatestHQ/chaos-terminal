#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Universal Chaos Terminal release contract CLI (D25-A: preflight, build-sealed, verify, publish-drive, upgrade-local).

Enforces fail-closed O_NOFOLLOW regular-file reads and NOFOLLOW_LINKS parent-directory checks
(plus POSIX world-writable rejection on security-sensitive paths) across all release stages.
Python 3.10+ standard library only (zero third-party pip deps, zero shell=True).
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ct_version  # noqa: E402
import install_autostart  # noqa: E402
import verify_sealed_release  # noqa: E402

DEFAULT_DRIVE_REMOTE = "gdrive:chaos-terminal"
DEFAULT_ARCHIVE_SUBDIR = "archived-superseded"
DEFAULT_DIST_DIR = ROOT / "dist"
DEFAULT_BASELINE_VERSION_CODE = ct_version.FALLBACK_VERSION_CODE  # 31
DEFAULT_APK_PACKAGE = "io.shafthq.chaosterm.android"
DEFAULT_APK_LABEL = "Chaos Terminal"
DEFAULT_MIN_SDK_VERSION = 29

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_DARWIN_SYSTEM_SYMLINKS = frozenset({Path("/var"), Path("/tmp"), Path("/etc")})
_BARE_CALVER_RE = re.compile(r"^4\.\d{8}\.(?:0|[1-9]\d*)$", re.ASCII)
_VERSION_IN_NAME_RE = re.compile(r"-v(\d+\.\d{8}\.\d+)(?:-[^.]+)?\.(?:apk|jar)$", re.IGNORECASE)
_LEGACY_VERSION_DIR_RE = re.compile(r"^v\d+\.\d{8}\.\d+$")
_FLAT_REMOTE_VERSION_TAIL_RE = re.compile(r"[:/]v\d+\.\d{8}\.\d+/?$")
_SAFE_SUBDIR_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MANAGED_DRIVE_ASSET_RE = re.compile(
    r"^chaos-terminal(?:-daemon)?-v\d+\.\d{8}\.\d+[^/\\]*\.(?:apk|jar)$"
)
_BADGING_PKG_RE = re.compile(
    r"package:\s+name='([^']+)'\s+versionCode='(\d+)'\s+versionName='([^']+)'"
)
_BADGING_LABEL_RE = re.compile(r"application-label:'([^']*)'")
_SENSITIVE_FILENAMES = frozenset(
    {
        "chaosterm-lock.properties",
        "lock-bundle.json",
        "pairing.yaml",
        "devices.json",
        "host-dock-seal.hmac",
        "runtime-status.json",
        "owner-identity-lock.json",
    }
)
_FORBIDDEN_STAGE_SUFFIXES = (".idsig", ".p12", ".pfx", ".jks", ".keystore", ".pem", ".key")
_SEALED_APK_ALLOWED_ENTRIES = frozenset(
    {
        "assets/chaosterm-lock.properties",
        "assets/certs/android-client-mtls.p12",
    }
)


def _emit(payload: dict[str, Any], *, as_json: bool, summary: str) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(summary)


def _assert_no_symlink_parents(path: Path, *, check_self: bool = True, reject_world_writable_parent: bool = False) -> None:
    """NOFOLLOW_LINKS parent-directory check: refuse '..' traversal and symlinked target/parent components."""
    raw = path.expanduser()
    if ".." in raw.parts:
        raise ValueError(f"NOFOLLOW_LINKS check failed: '..' path traversal segment rejected in {path}")
    abs_path = Path(os.path.abspath(str(raw)))
    cursor = abs_path if check_self else abs_path.parent
    checked: set[Path] = set()
    while cursor not in checked:
        checked.add(cursor)
        if os.path.lexists(cursor):
            st = os.lstat(cursor)
            if stat.S_ISLNK(st.st_mode):
                is_darwin_syslink = (
                    sys.platform == "darwin"
                    and cursor in _DARWIN_SYSTEM_SYMLINKS
                    and getattr(st, "st_uid", -1) == 0
                )
                if not is_darwin_syslink:
                    raise ValueError(f"NOFOLLOW_LINKS check failed: symlink component rejected at {cursor}")
        if cursor.parent == cursor:
            break
        cursor = cursor.parent

    if reject_world_writable_parent and os.name == "posix":
        if os.path.lexists(abs_path):
            self_st = os.lstat(abs_path)
            if stat.S_ISDIR(self_st.st_mode) and (self_st.st_mode & stat.S_IWOTH):
                raise ValueError(f"Refusing world-writable directory: {abs_path}")
        parent = abs_path.parent
        if os.path.lexists(parent):
            pst = os.lstat(parent)
            if stat.S_ISLNK(pst.st_mode):
                raise ValueError(f"NOFOLLOW_LINKS check failed: symlink parent directory {parent}")
            if pst.st_mode & stat.S_IWOTH:
                raise ValueError(f"Refusing world-writable parent directory: {parent}")
        anc = parent
        seen_anc: set[Path] = set()
        while anc not in seen_anc:
            seen_anc.add(anc)
            if os.path.lexists(anc):
                ast = os.lstat(anc)
                if stat.S_ISDIR(ast.st_mode) and (ast.st_mode & stat.S_IWOTH) and not (ast.st_mode & stat.S_ISVTX):
                    raise ValueError(f"Refusing non-sticky world-writable ancestor directory: {anc}")
            if anc.parent == anc:
                break
            anc = anc.parent


def _open_regular_nofollow(path: Path, *, mode: str = "rb", reject_world_writable_parent: bool = False):
    """Open an existing regular file with O_NOFOLLOW + O_NONBLOCK + O_BINARY + NOFOLLOW_LINKS parent check."""
    _assert_no_symlink_parents(
        path,
        check_self=True,
        reject_world_writable_parent=reject_world_writable_parent,
    )
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_BINARY
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file: {path}")
        if reject_world_writable_parent and os.name == "posix" and (st.st_mode & stat.S_IWOTH):
            raise ValueError(f"Refusing world-writable file: {path}")
        if "b" in mode:
            fh = os.fdopen(fd, mode)
        else:
            fh = os.fdopen(fd, mode, encoding="utf-8")
        fd = -1
        return fh
    finally:
        if fd >= 0:
            os.close(fd)


def _read_json_nofollow(path: Path, *, max_bytes: int = ct_version.MAX_META_BYTES) -> dict[str, Any]:
    with _open_regular_nofollow(path, mode="rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"JSON file exceeds {max_bytes} byte limit: {path}")
    return ct_version._parse_json_object_no_duplicates(raw.decode("utf-8"))


def _sha256_file_nofollow(path: Path) -> str:
    h = hashlib.sha256()
    with _open_regular_nofollow(path, mode="rb") as fh:
        while True:
            chunk = fh.read(65_536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_bytes(dest: Path, data: bytes, *, mode: int = 0o600) -> None:
    _assert_no_symlink_parents(dest, check_self=False)
    if os.path.lexists(dest) and stat.S_ISLNK(os.lstat(dest).st_mode):
        raise ValueError(f"Refusing symlink destination: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_BINARY
    fd = os.open(str(tmp), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name == "posix":
            os.chmod(tmp, 0o600)
        os.replace(str(tmp), str(dest))
    except BaseException:
        if fd >= 0:
            os.close(fd)
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _copy_regular_nofollow(
    src: Path,
    dest: Path,
    *,
    mode: int = 0o600,
    expected_sha256: str | None = None,
) -> str:
    """TOCTOU-hardened O_NOFOLLOW + O_BINARY atomic copy returning verified SHA-256."""
    _assert_no_symlink_parents(dest, check_self=False)
    if os.path.lexists(dest) and stat.S_ISLNK(os.lstat(dest).st_mode):
        raise ValueError(f"Refusing symlink destination: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_BINARY
    fd = os.open(str(tmp), flags, 0o600)
    h = hashlib.sha256()
    try:
        with _open_regular_nofollow(src, mode="rb") as rfh, os.fdopen(fd, "wb") as wfh:
            fd = -1
            while True:
                chunk = rfh.read(65_536)
                if not chunk:
                    break
                h.update(chunk)
                wfh.write(chunk)
            wfh.flush()
            os.fsync(wfh.fileno())
        digest = h.hexdigest()
        if expected_sha256 is not None and not hmac.compare_digest(digest, expected_sha256.lower()):
            raise RuntimeError(f"TOCTOU digest drift while copying {src.name}: {digest} != {expected_sha256}")
        if os.name == "posix":
            os.chmod(tmp, 0o600)
        os.replace(str(tmp), str(dest))
        return digest
    except BaseException:
        if fd >= 0:
            os.close(fd)
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _is_git_shallow(repo_root: Path) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--is-shallow-repository"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git rev-parse failed in {repo_root}: {(proc.stderr or proc.stdout).strip()}")
    return proc.stdout.strip().lower() == "true"


def find_valid_jdk() -> tuple[Path, Path]:
    """Locate a JDK installation that has both java and javac binaries."""
    candidates: list[Path] = []
    env_home = os.environ.get("JAVA_HOME", "").strip()
    if env_home:
        candidates.append(Path(env_home).expanduser())
    javac_on_path = shutil.which("javac")
    if javac_on_path:
        resolved = Path(javac_on_path).resolve()
        if resolved.parent.name == "bin":
            candidates.append(resolved.parent.parent)
    for base in (Path("/usr/lib/jvm"),):
        if base.is_dir():
            for child in sorted(base.iterdir(), reverse=True):
                if child.is_dir():
                    candidates.append(child)
    exe_suffix = ".exe" if os.name == "nt" else ""
    for home in candidates:
        javac_bin = home / "bin" / f"javac{exe_suffix}"
        java_bin = home / "bin" / f"java{exe_suffix}"
        if javac_bin.is_file() and java_bin.is_file() and os.access(javac_bin, os.X_OK):
            return home, javac_bin
    raise FileNotFoundError("No valid JDK with executable javac found (set JAVA_HOME to JDK 17/21)")


def _version_sort_key(path: Path) -> tuple[int, ...]:
    nums = re.findall(r"\d+", path.name)
    return tuple(int(n) for n in nums) if nums else (0,)


def find_android_build_tool(name: str) -> Path:
    """Locate an Android SDK build-tool binary (aapt2, zipalign, apksigner) across POSIX and Windows."""
    suffixes: tuple[str, ...] = (".exe", ".bat", ".cmd") if os.name == "nt" else ("",)
    direct = shutil.which(name)
    if direct:
        return Path(direct)
    sdk_roots = [
        os.environ.get("ANDROID_HOME", "").strip(),
        os.environ.get("ANDROID_SDK_ROOT", "").strip(),
        str(Path.home() / "Android" / "Sdk"),
        "/usr/lib/android-sdk",
    ]
    for root_raw in sdk_roots:
        if not root_raw:
            continue
        bt_dir = Path(root_raw).expanduser() / "build-tools"
        if not bt_dir.is_dir():
            continue
        for ver_dir in sorted(
            (d for d in bt_dir.iterdir() if d.is_dir()),
            key=_version_sort_key,
            reverse=True,
        ):
            for suffix in suffixes:
                cand = ver_dir / f"{name}{suffix}"
                if cand.is_file() and os.access(cand, os.X_OK):
                    return cand
    raise FileNotFoundError(f"Android build-tool {name!r} not found on PATH or ANDROID_HOME/build-tools")


def _canonical_secrets_dir() -> Path:
    """Resolve canonical .chaosterm-secrets dir WITHOUT .resolve() so NOFOLLOW_LINKS catches symlinks."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "chaos-terminal" / ".chaosterm-secrets"
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata:
            return Path(appdata).expanduser() / "chaos-terminal" / ".chaosterm-secrets"
    return Path.home() / ".config" / "chaos-terminal" / ".chaosterm-secrets"


def _resolve_signing_file(
    explicit_path: Path | None,
    env_var: str,
    filenames: tuple[str, ...],
) -> Path:
    if explicit_path is not None:
        return explicit_path.expanduser()
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        return Path(env_val).expanduser()
    canonical_dir = _canonical_secrets_dir()
    legacy_dir = Path.home() / ".chaosterm-secrets"
    for name in filenames:
        cand = canonical_dir / name
        if os.path.lexists(cand):
            return cand
    for name in filenames:
        cand = legacy_dir / name
        if os.path.lexists(cand):
            return cand
    return canonical_dir / filenames[0]


def _signing_paths(
    *,
    keystore_path: Path | None = None,
    keystore_pass_file: Path | None = None,
) -> tuple[Path, Path]:
    ks = _resolve_signing_file(
        keystore_path, "CHAOSTERM_ANDROID_KEYSTORE", ("android-release-signing.p12",)
    )
    pw = _resolve_signing_file(
        keystore_pass_file,
        "CHAOSTERM_ANDROID_KEYSTORE_PASS_FILE",
        ("android-release-signing.json", "android-release-signing.pass"),
    )
    return ks, pw


def _check_signing_files_readable(
    *,
    keystore_path: Path | None = None,
    keystore_pass_file: Path | None = None,
) -> list[str]:
    missing: list[str] = []
    for req in _signing_paths(keystore_path=keystore_path, keystore_pass_file=keystore_pass_file):
        try:
            _assert_no_symlink_parents(req, check_self=True)
        except ValueError:
            missing.append(str(req))
            continue
        if not req.is_file() or not os.access(req, os.R_OK):
            missing.append(str(req))
    return missing


def run_preflight(
    repo_root: Path = ROOT,
    *,
    version: str | None = None,
    baseline_version_code: int = DEFAULT_BASELINE_VERSION_CODE,
    skip_signing_check: bool = False,
    keystore_path: Path | None = None,
    keystore_pass_file: Path | None = None,
) -> dict[str, Any]:
    """Validate JDK (javac), Android build-tools, non-shallow git, CalVer, and signing readability."""
    if version is not None:
        clean_ver = version.strip().removeprefix("v")
        if not _BARE_CALVER_RE.fullmatch(clean_ver):
            raise ValueError(f"Invalid CalVer --version (expected 4.YYYYMMDD.INDEX): {version!r}")
        ct_version.parse_commit_version(clean_ver)
        version_code = ct_version.version_to_android_code(clean_ver)
        commit_sha = ""
        shallow = False
    else:
        shallow = _is_git_shallow(repo_root)
        if shallow:
            raise RuntimeError("Shallow git clone rejected for CalVer derivation; fetch full history or pass --version")
        meta = ct_version.derive_from_git(repo_root, major=ct_version.MAJOR)
        clean_ver = str(meta["version"])
        version_code = int(meta["android_version_code"])
        commit_sha = str(meta.get("commit_sha", ""))

    if isinstance(baseline_version_code, bool) or baseline_version_code < 0:
        raise ValueError(f"Invalid baseline_version_code: {baseline_version_code!r}")
    if version_code <= baseline_version_code:
        raise RuntimeError(
            f"Derived versionCode {version_code} must be strictly greater than baseline {baseline_version_code}"
        )

    jdk_home, javac_bin = find_valid_jdk()
    aapt2 = find_android_build_tool("aapt2")
    zipalign = find_android_build_tool("zipalign")
    apksigner = find_android_build_tool("apksigner")

    missing_signing = _check_signing_files_readable(
        keystore_path=keystore_path,
        keystore_pass_file=keystore_pass_file,
    )
    if missing_signing and not skip_signing_check:
        raise FileNotFoundError(f"Missing or unreadable owner signing file(s): {', '.join(missing_signing)}")

    resolved_ks, resolved_pw = _signing_paths(
        keystore_path=keystore_path,
        keystore_pass_file=keystore_pass_file,
    )
    return {
        "ok": True,
        "action": "preflight",
        "version": clean_ver,
        "version_code": version_code,
        "commit_sha": commit_sha,
        "git_shallow": shallow,
        "jdk_home": str(jdk_home),
        "javac": str(javac_bin),
        "aapt2": str(aapt2),
        "zipalign": str(zipalign),
        "apksigner": str(apksigner),
        "keystore_path": str(resolved_ks),
        "keystore_pass_file": str(resolved_pw),
        "signing_configured": len(missing_signing) == 0,
    }


def _read_bounded_zip_entry(zf: zipfile.ZipFile, entry_name: str, *, max_bytes: int = ct_version.MAX_META_BYTES) -> bytes:
    try:
        info = zf.getinfo(entry_name)
    except KeyError as exc:
        raise RuntimeError(f"Archive missing required entry {entry_name}") from exc
    if info.file_size > max_bytes:
        raise RuntimeError(f"Archive entry {entry_name} exceeds {max_bytes} byte limit ({info.file_size} bytes)")
    with zf.open(info, "r") as member_fh:
        raw = member_fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise RuntimeError(f"Archive entry {entry_name} decompressed past {max_bytes} byte limit")
    return raw


def _validate_archive_entries(
    zf: zipfile.ZipFile,
    archive_name: str,
    *,
    label: str,
    sealed: bool = False,
) -> list[zipfile.ZipInfo]:
    infos = zf.infolist()
    allow_sealed_apk = sealed and label == "APK"
    seen_sealed_allowed: set[str] = set()
    for info in infos:
        member = info.filename
        raw_member = getattr(info, "orig_filename", member)
        parts = [p for p in re.split(r"[\\/]", member) if p]
        has_drive = (len(member) >= 2 and member[1] == ":") or any(":" in p for p in parts[:1])
        if member.startswith("/") or member.startswith("\\") or ".." in parts or has_drive:
            raise RuntimeError(f"Unsafe path in {label} {archive_name}: {member!r}")
        if allow_sealed_apk and raw_member == member and member in _SEALED_APK_ALLOWED_ENTRIES:
            if member in seen_sealed_allowed:
                raise RuntimeError(f"Duplicate sealed APK allowlisted entry in {label} {archive_name}: {member!r}")
            seen_sealed_allowed.add(member)
            continue
        base = parts[-1].lower() if parts else ""
        if base in _SENSITIVE_FILENAMES or base.endswith(_FORBIDDEN_STAGE_SUFFIXES):
            raise RuntimeError(f"Forbidden secret/key entry in {label} {archive_name}: {member!r}")
    return infos


def _inspect_daemon_jar_nofollow(
    jar_path: Path,
    *,
    expected_version: str | None = None,
    expected_version_code: int | None = None,
    reject_world_writable_parent: bool = False,
) -> dict[str, Any]:
    """Single-pass O_NOFOLLOW daemon JAR inspection: SHA-256, archive hygiene, bounded embedded metadata & bridge purity."""
    h = hashlib.sha256()
    with _open_regular_nofollow(
        jar_path, mode="rb", reject_world_writable_parent=reject_world_writable_parent
    ) as fh:
        while True:
            chunk = fh.read(65_536)
            if not chunk:
                break
            h.update(chunk)
        fh.seek(0)
        with zipfile.ZipFile(fh, "r") as zf:
            infos = _validate_archive_entries(zf, jar_path.name, label="daemon JAR")
            meta_count = sum(1 for info in infos if info.filename == ct_version.EMBEDDED_META_JAR_ENTRY)
            if meta_count > 1:
                raise RuntimeError(
                    f"Daemon JAR {jar_path.name} contains duplicate {ct_version.EMBEDDED_META_JAR_ENTRY} entries ({meta_count})"
                )
            names = {info.filename for info in infos}
            raw_meta = _read_bounded_zip_entry(zf, ct_version.EMBEDDED_META_JAR_ENTRY)
            embedded = ct_version._parse_json_object_no_duplicates(raw_meta.decode("utf-8"))
            emb_ver = str(embedded.get("version", "")).strip().removeprefix("v")
            if not _BARE_CALVER_RE.fullmatch(emb_ver):
                raise ValueError(f"Invalid CalVer in daemon JAR embedded metadata: {emb_ver!r}")
            derived_vc = ct_version.version_to_android_code(emb_ver)
            emb_vc = embedded.get("android_version_code")
            if not isinstance(emb_vc, int) or isinstance(emb_vc, bool) or emb_vc != derived_vc:
                raise RuntimeError(f"Daemon JAR embedded android_version_code {emb_vc!r} != {derived_vc}")
            if expected_version is not None and emb_ver != expected_version:
                raise RuntimeError(f"Daemon JAR embedded version {emb_ver!r} != expected {expected_version!r}")
            if expected_version_code is not None and emb_vc != expected_version_code:
                raise RuntimeError(f"Daemon JAR embedded android_version_code {emb_vc!r} != {expected_version_code}")
            missing_bridges = sorted(verify_sealed_release.REQUIRED_DAEMON_BRIDGES - names)
            if missing_bridges:
                raise RuntimeError(f"Daemon JAR missing required bridge(s): {', '.join(missing_bridges)}")
    return {
        "ok": True,
        "artifact": jar_path.name,
        "sha256": h.hexdigest(),
        "embedded_version": emb_ver,
        "embedded_version_code": emb_vc,
        "embedded_meta": embedded,
    }


def verify_daemon_jar_embedded_meta(jar_path: Path, expected_version: str, expected_version_code: int) -> dict[str, Any]:
    """Verify daemon JAR with O_NOFOLLOW + embedded META-INF/chaos-terminal/release-meta.json + bridge purity."""
    info = _inspect_daemon_jar_nofollow(
        jar_path,
        expected_version=expected_version,
        expected_version_code=expected_version_code,
    )
    info.pop("embedded_meta", None)
    return info


def verify_android_apk_contract(
    apk_path: Path,
    expected_version: str,
    expected_version_code: int,
    *,
    require_signature: bool = True,
    sealed: bool = False,
    aapt2_bin: Path | None = None,
    apksigner_bin: Path | None = None,
) -> dict[str, Any]:
    """Verify APK badging (CalVer, versionCode, package, label) and apksigner v2/v3 signature."""
    _assert_no_symlink_parents(apk_path, check_self=True)
    with _open_regular_nofollow(apk_path, mode="rb") as fh, zipfile.ZipFile(fh, "r") as zf:
        _validate_archive_entries(zf, apk_path.name, label="APK", sealed=sealed)

    aapt2 = aapt2_bin or find_android_build_tool("aapt2")
    badging = subprocess.run(
        [str(aapt2), "dump", "badging", str(apk_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if badging.returncode != 0:
        raise RuntimeError(f"aapt2 dump badging failed: {(badging.stderr or badging.stdout).strip()}")
    pkg_m = _BADGING_PKG_RE.search(badging.stdout)
    if not pkg_m:
        raise RuntimeError(f"Could not parse package badging for {apk_path.name}")
    pkg_name, vc_str, ver_name = pkg_m.group(1), pkg_m.group(2), pkg_m.group(3)
    if pkg_name != DEFAULT_APK_PACKAGE:
        raise RuntimeError(f"APK package {pkg_name!r} != {DEFAULT_APK_PACKAGE!r}")
    if int(vc_str) != expected_version_code:
        raise RuntimeError(f"APK versionCode {vc_str} != expected {expected_version_code}")
    if ver_name != expected_version:
        raise RuntimeError(f"APK versionName {ver_name!r} != expected {expected_version!r}")
    label_m = _BADGING_LABEL_RE.search(badging.stdout)
    if not label_m or label_m.group(1) != DEFAULT_APK_LABEL:
        raise RuntimeError(
            f"APK application-label {label_m.group(1) if label_m else None!r} != {DEFAULT_APK_LABEL!r}"
        )

    signer_verified = False
    if require_signature:
        apksigner = apksigner_bin or find_android_build_tool("apksigner")
        sig_proc = subprocess.run(
            [
                str(apksigner),
                "verify",
                "--verbose",
                "--print-certs",
                "--min-sdk-version",
                str(DEFAULT_MIN_SDK_VERSION),
                str(apk_path),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        if sig_proc.returncode != 0:
            raise RuntimeError(f"apksigner verify failed: {(sig_proc.stderr or sig_proc.stdout).strip()}")
        signer_verified = True

    return {
        "ok": True,
        "artifact": apk_path.name,
        "sha256": _sha256_file_nofollow(apk_path),
        "package": pkg_name,
        "version_name": ver_name,
        "version_code": int(vc_str),
        "signature_verified": signer_verified,
    }


def _find_single_artifact(dist_dir: Path, pattern: str, label: str) -> Path:
    matches = sorted(
        p for p in dist_dir.glob(pattern)
        if os.path.lexists(p) and not p.is_symlink() and p.is_file()
    )
    if len(matches) != 1:
        raise FileNotFoundError(
            f"Expected exactly 1 {label} matching {pattern!r} in {dist_dir}, found {[m.name for m in matches]}"
        )
    return matches[0]


def _scan_stage_dir_for_forbidden_files(dist_dir: Path) -> list[str]:
    issues: list[str] = []
    for entry in sorted(dist_dir.iterdir()):
        if entry.is_symlink():
            issues.append(f"symlink forbidden in release dir: {entry.name}")
            continue
        low = entry.name.lower()
        if low in _SENSITIVE_FILENAMES:
            issues.append(f"sensitive file forbidden in release dir: {entry.name}")
        if low.endswith(_FORBIDDEN_STAGE_SUFFIXES):
            issues.append(f"forbidden artifact suffix in release dir: {entry.name}")
        if verify_sealed_release.is_shadow_checksum_artifact(entry.name):
            issues.append(f"shadow checksum artifact forbidden: {entry.name}")
    return issues


def write_and_verify_sha256sums(dist_dir: Path, filenames: list[str]) -> Path:
    """Write deterministic SHA256SUMS.txt and verify every entry immediately."""
    _assert_no_symlink_parents(dist_dir, check_self=True)
    lines: list[str] = []
    for name in sorted(filenames):
        target = dist_dir / name
        digest = _sha256_file_nofollow(target)
        lines.append(f"{digest}  {name}")
    sums_path = dist_dir / "SHA256SUMS.txt"
    _atomic_write_bytes(sums_path, ("\n".join(lines) + "\n").encode("utf-8"), mode=0o600)
    return sums_path


def build_sealed_release(
    *,
    repo_root: Path = ROOT,
    dist_dir: Path = DEFAULT_DIST_DIR,
    version: str | None = None,
    daemon_jar: Path | None = None,
    apk_path: Path | None = None,
    skip_maven: bool = False,
    skip_apk: bool = False,
    ephemeral_debug_keystore: bool = False,
) -> dict[str, Any]:
    """Build/stage CalVer daemon JAR (embedded RELEASE_META), APK, RELEASE_META.json & SHA256SUMS.txt."""
    _assert_no_symlink_parents(dist_dir, check_self=True, reject_world_writable_parent=True)
    dist_dir.mkdir(parents=True, exist_ok=True)

    if version is not None:
        clean_ver = version.strip().removeprefix("v")
        if not _BARE_CALVER_RE.fullmatch(clean_ver):
            raise ValueError(f"Invalid CalVer --version: {version!r}")
        vcode = ct_version.version_to_android_code(clean_ver)
        meta: dict[str, Any] = {
            "schema_version": 1,
            "version": clean_ver,
            "android_version_code": vcode,
            "major": ct_version.MAJOR,
        }
    else:
        if _is_git_shallow(repo_root):
            raise RuntimeError("Shallow git clone rejected; pass --version or fetch full history")
        meta = ct_version.derive_from_git(repo_root, major=ct_version.MAJOR)
        clean_ver = str(meta["version"])
        vcode = int(meta["android_version_code"])

    meta_path = dist_dir / "RELEASE_META.json"
    _atomic_write_bytes(
        meta_path,
        (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        mode=0o600,
    )

    if daemon_jar is not None:
        src_jar = daemon_jar.expanduser()
        _assert_no_symlink_parents(src_jar, check_self=True)
    else:
        if not skip_maven:
            mvn_proc = subprocess.run(
                ["bash", str(repo_root / "scripts" / "mvn_retry.sh"), "-B", "-ntp", "package", "-DskipTests"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                check=False,
                timeout=900,
            )
            if mvn_proc.returncode != 0:
                raise RuntimeError(f"Maven daemon package failed: {(mvn_proc.stderr or mvn_proc.stdout)[-600:]}")
        src_jar = repo_root / "chaos-server" / "target" / "chaos-terminal-daemon.jar"
        _assert_no_symlink_parents(src_jar, check_self=True)

    staged_jar_name = f"chaos-terminal-daemon-v{clean_ver}.jar"
    staged_jar = dist_dir / staged_jar_name
    _copy_regular_nofollow(src_jar, staged_jar, mode=0o600)
    ct_version.embed_release_meta_in_jar(staged_jar, meta_path)

    staged_files = [staged_jar_name, "RELEASE_META.json"]

    if apk_path is not None:
        src_apk = apk_path.expanduser()
        _assert_no_symlink_parents(src_apk, check_self=True)
        staged_apk_name = f"chaos-terminal-v{clean_ver}.apk"
        _copy_regular_nofollow(src_apk, dist_dir / staged_apk_name, mode=0o600)
        staged_files.append(staged_apk_name)
    elif not skip_apk:
        env = dict(os.environ)
        env["CHAOSTERM_DERIVED_VERSION"] = clean_ver
        env["CHAOSTERM_DERIVED_VERSION_CODE"] = str(vcode)
        cmd = ["bash", str(repo_root / "android-app" / "build-apk.sh")]
        if ephemeral_debug_keystore:
            cmd.append("--ephemeral-debug-keystore")
        apk_proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=900,
        )
        if apk_proc.returncode != 0:
            raise RuntimeError(f"APK build failed: {(apk_proc.stderr or apk_proc.stdout)[-600:]}")
        built_apk = repo_root / "android-app" / "build" / "standalone" / "chaosterm-android-release-signed.apk"
        _assert_no_symlink_parents(built_apk, check_self=True)
        staged_apk_name = f"chaos-terminal-v{clean_ver}.apk"
        _copy_regular_nofollow(built_apk, dist_dir / staged_apk_name, mode=0o600)
        staged_files.append(staged_apk_name)

    write_and_verify_sha256sums(dist_dir, staged_files)
    return {
        "ok": True,
        "action": "build-sealed",
        "version": clean_ver,
        "version_code": vcode,
        "dist_dir": str(dist_dir),
        "artifacts": sorted(staged_files),
    }


def verify_dist_dir(
    dist_dir: Path,
    *,
    version: str | None = None,
    allow_unsigned_apk: bool = False,
    sealed: bool = False,
    aapt2_bin: Path | None = None,
    apksigner_bin: Path | None = None,
) -> dict[str, Any]:
    """Verify staged release dir: RELEASE_META.json, daemon JAR embedded meta, APK, SHA256SUMS & zero secrets."""
    _assert_no_symlink_parents(dist_dir, check_self=True)
    if not dist_dir.is_dir():
        raise FileNotFoundError(f"Release directory not found: {dist_dir}")

    stage_issues = _scan_stage_dir_for_forbidden_files(dist_dir)
    if stage_issues:
        raise RuntimeError("Release directory hygiene violation: " + "; ".join(stage_issues))

    meta_path = dist_dir / "RELEASE_META.json"
    meta = _read_json_nofollow(meta_path)
    meta_ver = str(meta.get("version", "")).strip().removeprefix("v")
    if not _BARE_CALVER_RE.fullmatch(meta_ver):
        raise ValueError(f"Invalid CalVer in RELEASE_META.json: {meta_ver!r}")
    eff_ver = version.strip().removeprefix("v") if version is not None else meta_ver
    if not _BARE_CALVER_RE.fullmatch(eff_ver):
        raise ValueError(f"Invalid CalVer --version: {version!r}")
    if meta_ver != eff_ver:
        raise RuntimeError(f"RELEASE_META.json version {meta_ver!r} != expected --version {eff_ver!r}")
    version_code = ct_version.version_to_android_code(eff_ver)
    raw_vc = meta.get("android_version_code")
    if not isinstance(raw_vc, int) or isinstance(raw_vc, bool) or raw_vc != version_code:
        raise RuntimeError(
            f"RELEASE_META.json android_version_code={raw_vc!r} != derived {version_code}"
        )

    jar_path = _find_single_artifact(dist_dir, f"chaos-terminal-daemon-v{eff_ver}*.jar", "daemon JAR")
    apk_path = _find_single_artifact(dist_dir, f"chaos-terminal-v{eff_ver}*.apk", "APK")

    jar_res = verify_daemon_jar_embedded_meta(jar_path, eff_ver, version_code)
    apk_res = verify_android_apk_contract(
        apk_path,
        eff_ver,
        version_code,
        require_signature=not allow_unsigned_apk,
        sealed=sealed,
        aapt2_bin=aapt2_bin,
        apksigner_bin=apksigner_bin,
    )

    bundle_report = verify_sealed_release.verify_bundle_directory(
        dist_dir,
        release_tag=f"v{eff_ver}",
        verify_signatures=False,
        allow_shadow_checksums=False,
        sealed_apk=sealed,
    )
    if not bundle_report.ok:
        raise RuntimeError("verify_sealed_release failed: " + "; ".join(bundle_report.errors))

    checked_names = {entry.filename for entry in bundle_report.verified_artifacts}
    required_names = {jar_path.name, apk_path.name, "RELEASE_META.json"}
    missing_from_sums = sorted(required_names - checked_names)
    if missing_from_sums:
        raise RuntimeError(f"SHA256SUMS.txt missing required artifact(s): {', '.join(missing_from_sums)}")

    return {
        "ok": True,
        "action": "verify",
        "version": eff_ver,
        "version_code": version_code,
        "daemon_jar": jar_res,
        "apk": apk_res,
        "verified_count": len(bundle_report.verified_artifacts),
    }


def _infer_calver_from_filename(name: str) -> str:
    m = _VERSION_IN_NAME_RE.search(name)
    return m.group(1) if m else "unknown"


def _validate_flat_remote(remote: str, archive_subdir: str) -> tuple[str, str]:
    clean_remote = remote.strip().rstrip("/")
    if (
        not clean_remote
        or clean_remote.startswith("-")
        or ":" not in clean_remote
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in clean_remote)
    ):
        raise ValueError(f"Invalid rclone remote: {remote!r}")
    remote_path = clean_remote.split(":", 1)[1]
    if ".." in [p for p in re.split(r"[\\/]", remote_path) if p]:
        raise ValueError(f"Path traversal rejected in rclone remote: {remote!r}")
    if _FLAT_REMOTE_VERSION_TAIL_RE.search(clean_remote):
        raise ValueError(
            f"D25-A requires flat-latest remote (e.g. 'gdrive:chaos-terminal'), refusing versioned path: {remote!r}"
        )
    clean_sub = archive_subdir.strip().strip("/")
    if not clean_sub or clean_sub.startswith("-") or not _SAFE_SUBDIR_RE.fullmatch(clean_sub) or clean_sub in (".", ".."):
        raise ValueError(f"Invalid archive_subdir: {archive_subdir!r}")
    return clean_remote, clean_sub


def _rclone_lsjson(remote: str, *, flag: str) -> list[dict[str, Any]]:
    proc = subprocess.run(
        ["rclone", "lsjson", flag, remote],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"rclone lsjson {flag} {remote} failed (rc={proc.returncode}): {err}")
    data = json.loads(proc.stdout or "[]")
    if not isinstance(data, list):
        raise RuntimeError(f"Unexpected rclone lsjson output for {remote}")
    return [item for item in data if isinstance(item, dict)]


def publish_flat_drive(
    dist_dir: Path,
    *,
    remote: str = DEFAULT_DRIVE_REMOTE,
    archive_subdir: str = DEFAULT_ARCHIVE_SUBDIR,
    migrate_legacy: bool = False,
    dry_run: bool = False,
    sealed: bool = False,
    aapt2_bin: Path | None = None,
    apksigner_bin: Path | None = None,
) -> dict[str, Any]:
    """Upload fresh digest-suffixed release to flat-latest Drive, check --one-way, then archive prior."""
    clean_remote, clean_archive = _validate_flat_remote(remote, archive_subdir)
    _assert_no_symlink_parents(dist_dir, check_self=True)

    stage_issues = _scan_stage_dir_for_forbidden_files(dist_dir)
    if stage_issues:
        raise RuntimeError("Refusing Drive publish due to stage hygiene violations: " + "; ".join(stage_issues))

    meta = _read_json_nofollow(dist_dir / "RELEASE_META.json")
    ver = str(meta.get("version", "")).strip().removeprefix("v")
    if not _BARE_CALVER_RE.fullmatch(ver):
        raise ValueError(f"Invalid version in RELEASE_META.json: {ver!r}")
    vcode = ct_version.version_to_android_code(ver)
    raw_vc = meta.get("android_version_code")
    if not isinstance(raw_vc, int) or isinstance(raw_vc, bool) or raw_vc != vcode:
        raise RuntimeError(
            f"RELEASE_META.json android_version_code={raw_vc!r} != derived {vcode}"
        )

    jar_src = _find_single_artifact(dist_dir, f"chaos-terminal-daemon-v{ver}*.jar", "daemon JAR")
    apk_src = _find_single_artifact(dist_dir, f"chaos-terminal-v{ver}*.apk", "APK")
    jar_info = verify_daemon_jar_embedded_meta(jar_src, ver, vcode)
    apk_info = verify_android_apk_contract(
        apk_src,
        ver,
        vcode,
        require_signature=True,
        sealed=sealed,
        aapt2_bin=aapt2_bin,
        apksigner_bin=apksigner_bin,
    )

    bundle_report = verify_sealed_release.verify_bundle_directory(
        dist_dir,
        release_tag=f"v{ver}",
        verify_signatures=False,
        allow_shadow_checksums=False,
        sealed_apk=sealed,
    )
    if not bundle_report.ok:
        raise RuntimeError("Pre-upload SHA256SUMS verification failed: " + "; ".join(bundle_report.errors))
    required_names = {jar_src.name, apk_src.name, "RELEASE_META.json"}
    checked_names = {entry.filename for entry in bundle_report.verified_artifacts}
    missing_from_sums = sorted(required_names - checked_names)
    if missing_from_sums:
        raise RuntimeError(f"Pre-upload SHA256SUMS.txt missing required artifact(s): {', '.join(missing_from_sums)}")

    apk_sha = str(apk_info["sha256"])
    jar_sha = str(jar_info["sha256"])
    fresh_apk_name = f"chaos-terminal-v{ver}-{apk_sha[:8]}.apk"
    fresh_jar_name = f"chaos-terminal-daemon-v{ver}-{jar_sha[:8]}.jar"

    existing_entries = _rclone_lsjson(clean_remote, flag="--files-only")
    existing_names = [str(item.get("Name", "")).strip() for item in existing_entries if item.get("Name")]

    for fresh_name in (fresh_apk_name, fresh_jar_name):
        if fresh_name in existing_names:
            raise RuntimeError(f"Fresh Drive filename collision detected for {fresh_name}")

    active_names = {fresh_apk_name, fresh_jar_name, "RELEASE_META.json", "SHA256SUMS.txt"}
    superseded_files = sorted(
        name
        for name in existing_names
        if name not in active_names
        and ".." not in name
        and not verify_sealed_release.is_protected_asset(name)
        and _MANAGED_DRIVE_ASSET_RE.fullmatch(name)
    )
    archive_moves: list[dict[str, str]] = []
    for old_name in superseded_files:
        old_ver = _infer_calver_from_filename(old_name)
        archive_moves.append(
            {
                "src": f"{clean_remote}/{old_name}",
                "dst": f"{clean_remote}/{clean_archive}/v{old_ver}/{old_name}",
            }
        )

    legacy_dir_moves: list[dict[str, str]] = []
    if migrate_legacy:
        existing_dirs = _rclone_lsjson(clean_remote, flag="--dirs-only")
        for item in sorted(existing_dirs, key=lambda x: str(x.get("Name", ""))):
            dname = str(item.get("Name", "")).strip()
            if _LEGACY_VERSION_DIR_RE.fullmatch(dname):
                legacy_dir_moves.append(
                    {
                        "src": f"{clean_remote}/{dname}",
                        "dst": f"{clean_remote}/{clean_archive}/{dname}",
                    }
                )

    if dry_run:
        return {
            "ok": True,
            "action": "publish-drive",
            "dry_run": True,
            "remote": clean_remote,
            "version": ver,
            "upload_files": sorted(active_names),
            "archive_moves": archive_moves,
            "legacy_dir_moves": legacy_dir_moves,
        }

    # Two-phase flat-latest publish: upload & verify immutable digest-suffixed binaries FIRST,
    # then flip RELEASE_META.json + SHA256SUMS.txt and verify --one-way before archiving prior assets.
    with tempfile.TemporaryDirectory(prefix="chaos-terminal-drive-stage-") as td:
        stage = Path(os.path.realpath(td))
        bin_stage = stage / "binaries"
        bin_stage.mkdir(mode=0o700)
        _copy_regular_nofollow(apk_src, bin_stage / fresh_apk_name, mode=0o600, expected_sha256=apk_sha)
        _copy_regular_nofollow(jar_src, bin_stage / fresh_jar_name, mode=0o600, expected_sha256=jar_sha)

        copy_bins = subprocess.run(
            ["rclone", "copy", str(bin_stage), clean_remote],
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
        )
        if copy_bins.returncode != 0:
            raise RuntimeError(
                f"rclone copy binaries to {clean_remote} failed (rc={copy_bins.returncode}): "
                f"{(copy_bins.stderr or copy_bins.stdout).strip()}"
            )

        check_bins = subprocess.run(
            ["rclone", "check", "--one-way", str(bin_stage), clean_remote],
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
        if check_bins.returncode != 0:
            raise RuntimeError(
                f"rclone check --one-way failed on binaries (rc={check_bins.returncode}); refusing to update metadata or archive: "
                f"{(check_bins.stderr or check_bins.stdout).strip()}"
            )

        meta_stage = stage / "meta"
        meta_stage.mkdir(mode=0o700)
        out_meta = dict(meta)
        out_meta["version"] = ver
        out_meta["android_version_code"] = vcode
        out_meta["fresh_upload_apk_name"] = fresh_apk_name
        out_meta["fresh_upload_jar_name"] = fresh_jar_name
        out_meta["drive_layout"] = "flat-latest"
        _atomic_write_bytes(
            meta_stage / "RELEASE_META.json",
            (json.dumps(out_meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            mode=0o600,
        )
        meta_sha = _sha256_file_nofollow(meta_stage / "RELEASE_META.json")
        sums_lines = sorted(
            [
                f"{apk_sha}  {fresh_apk_name}",
                f"{jar_sha}  {fresh_jar_name}",
                f"{meta_sha}  RELEASE_META.json",
            ],
            key=lambda line: line.split("  ", 1)[1],
        )
        _atomic_write_bytes(
            meta_stage / "SHA256SUMS.txt",
            ("\n".join(sums_lines) + "\n").encode("utf-8"),
            mode=0o600,
        )

        copy_meta = subprocess.run(
            ["rclone", "copy", str(meta_stage), clean_remote],
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
        if copy_meta.returncode != 0:
            raise RuntimeError(
                f"rclone copy metadata to {clean_remote} failed (rc={copy_meta.returncode}): "
                f"{(copy_meta.stderr or copy_meta.stdout).strip()}"
            )

        check_meta = subprocess.run(
            ["rclone", "check", "--one-way", str(meta_stage), clean_remote],
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
        if check_meta.returncode != 0:
            raise RuntimeError(
                f"rclone check --one-way failed on metadata (rc={check_meta.returncode}); refusing to archive prior release: "
                f"{(check_meta.stderr or check_meta.stdout).strip()}"
            )

    # Archive superseded assets strictly AFTER rclone check --one-way passes.
    for mv in archive_moves:
        mv_proc = subprocess.run(
            ["rclone", "moveto", mv["src"], mv["dst"]],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        if mv_proc.returncode != 0:
            raise RuntimeError(
                f"rclone moveto {mv['src']} -> {mv['dst']} failed (rc={mv_proc.returncode}): "
                f"{(mv_proc.stderr or mv_proc.stdout).strip()}"
            )
    for mv in legacy_dir_moves:
        mv_proc = subprocess.run(
            ["rclone", "move", "--delete-empty-src-dirs", mv["src"], mv["dst"]],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        if mv_proc.returncode != 0:
            raise RuntimeError(
                f"rclone move {mv['src']} -> {mv['dst']} failed (rc={mv_proc.returncode}): "
                f"{(mv_proc.stderr or mv_proc.stdout).strip()}"
            )

    return {
        "ok": True,
        "action": "publish-drive",
        "dry_run": False,
        "remote": clean_remote,
        "version": ver,
        "upload_files": sorted(active_names),
        "rclone_check_one_way": "0 differences found",
        "archived_files": archive_moves,
        "archived_legacy_dirs": legacy_dir_moves,
    }


def upgrade_local_daemon(
    daemon_jar: Path,
    *,
    release_meta_path: Path | None = None,
    home_dir: Path | None = None,
    config_file: Path | None = None,
    expected_sha256: str | None = None,
    verify_spki_pin: bool = True,
    probe_port: bool = False,
    port: int | None = 9443,
    probe_timeout_seconds: float = 5.0,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Verify candidate daemon JAR (O_NOFOLLOW + parent check), write adjacent RELEASE_META & supervised upgrade."""
    raw_jar = daemon_jar.expanduser()
    _assert_no_symlink_parents(raw_jar, check_self=True, reject_world_writable_parent=True)
    if not raw_jar.is_file():
        raise FileNotFoundError(f"Candidate daemon JAR not found: {daemon_jar}")

    # Single-pass O_NOFOLLOW hash + bounded embedded RELEASE_META.json + bridge purity check.
    jar_info = _inspect_daemon_jar_nofollow(raw_jar, reject_world_writable_parent=True)
    jar_sha = str(jar_info["sha256"])
    if expected_sha256 is not None:
        clean_sha = expected_sha256.strip().lower()
        if not _SHA256_RE.fullmatch(clean_sha):
            raise ValueError(f"Invalid --expected-sha256: {expected_sha256!r}")
        if not hmac.compare_digest(jar_sha, clean_sha):
            raise RuntimeError(f"Candidate daemon JAR SHA-256 mismatch: expected {clean_sha}, got {jar_sha}")

    embedded_meta = jar_info["embedded_meta"]
    ver = str(jar_info["embedded_version"])
    vcode = int(jar_info["embedded_version_code"])

    meta_payload = dict(embedded_meta)
    meta_payload["version"] = ver
    meta_payload["android_version_code"] = vcode
    if release_meta_path is not None:
        ext_meta = _read_json_nofollow(release_meta_path.expanduser())
        if str(ext_meta.get("version", "")).strip().removeprefix("v") != ver:
            raise RuntimeError("External RELEASE_META.json version disagrees with daemon JAR embedded metadata")
        if "android_version_code" in ext_meta:
            raw_ext_vc = ext_meta["android_version_code"]
            if not isinstance(raw_ext_vc, int) or isinstance(raw_ext_vc, bool) or raw_ext_vc != vcode:
                raise RuntimeError(
                    f"External RELEASE_META.json android_version_code={raw_ext_vc!r} != {vcode}"
                )
        meta_payload = dict(ext_meta)
        meta_payload["version"] = ver
        meta_payload["android_version_code"] = vcode

    target_os = install_autostart.detect_target_os("auto")
    eff_home = home_dir.expanduser() if home_dir is not None else None
    effective_config = config_file.expanduser() if config_file is not None else None
    if verify_spki_pin and effective_config is None:
        default_lock = (
            install_autostart.resolve_config_base_dir(home_dir=eff_home)
            / "chaos-terminal"
            / "chaosterm-lock.properties"
        )
        if os.path.lexists(default_lock):
            _assert_no_symlink_parents(default_lock, check_self=True, reject_world_writable_parent=True)
            if default_lock.is_file():
                effective_config = default_lock
        if effective_config is None and not dry_run:
            raise FileNotFoundError(
                f"SPKI pin guard is enabled but chaosterm-lock.properties was not found at {default_lock}; "
                "pass --config-file <path> or explicit --skip-spki-guard"
            )
    elif effective_config is not None:
        _assert_no_symlink_parents(effective_config, check_self=True, reject_world_writable_parent=True)

    dest_jar = install_autostart.resolve_persistent_jar_path(target_os, home_dir=eff_home)
    _assert_no_symlink_parents(dest_jar, check_self=True, reject_world_writable_parent=True)
    dest_meta = dest_jar.parent / "RELEASE_META.json"
    _assert_no_symlink_parents(dest_meta, check_self=True)

    if dry_run:
        return {
            "ok": True,
            "action": "upgrade-local",
            "dry_run": True,
            "version": ver,
            "version_code": vcode,
            "daemon_jar": str(raw_jar),
            "sha256": jar_sha,
            "dest_jar": str(dest_jar),
            "dest_meta": str(dest_meta),
            "spki_config_file": str(effective_config) if effective_config is not None else None,
        }

    _, javac_bin = find_valid_jdk()
    java_bin = javac_bin.parent / ("java.exe" if os.name == "nt" else "java")
    prev_meta_bytes: bytes | None = None
    if os.path.lexists(dest_meta):
        with _open_regular_nofollow(dest_meta, mode="rb") as fh:
            prev_raw = fh.read(ct_version.MAX_META_BYTES + 1)
        if len(prev_raw) > ct_version.MAX_META_BYTES:
            raise ValueError(f"Existing RELEASE_META.json exceeds {ct_version.MAX_META_BYTES} byte limit: {dest_meta}")
        prev_meta_bytes = prev_raw

    meta_bytes = (json.dumps(meta_payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_bytes(dest_meta, meta_bytes, mode=0o600)
    try:
        result = install_autostart.supervised_upgrade_daemon_jar(
            source_jar=raw_jar,
            target_os=target_os,
            java_bin=java_bin,
            home_dir=eff_home,
            config_file=effective_config,
            expected_sha256=jar_sha,
            port=port,
            probe_port=probe_port,
            probe_timeout_seconds=probe_timeout_seconds,
            verify_spki_pin=verify_spki_pin,
            expected_version=ver,
        )
    except BaseException:
        if prev_meta_bytes is not None:
            _atomic_write_bytes(dest_meta, prev_meta_bytes, mode=0o600)
        else:
            with contextlib.suppress(OSError):
                dest_meta.unlink()
        raise

    if not result.get("upgraded"):
        if prev_meta_bytes is not None:
            _atomic_write_bytes(dest_meta, prev_meta_bytes, mode=0o600)
        else:
            with contextlib.suppress(OSError):
                dest_meta.unlink()
        raise RuntimeError(f"Supervised daemon upgrade did not succeed (rolled_back={result.get('rolled_back')})")

    return {
        "ok": True,
        "action": "upgrade-local",
        "dry_run": False,
        "version": ver,
        "version_code": vcode,
        "sha256": jar_sha,
        "dest_jar": str(dest_jar),
        "dest_meta": str(dest_meta),
        "upgrade_result": result,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Chaos Terminal universal release contract CLI (D25-A)")
    sub = ap.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="Validate JDK (javac), build-tools, git history, CalVer & signing files")
    p_pre.add_argument("--version", default=None)
    p_pre.add_argument("--baseline-version-code", type=int, default=DEFAULT_BASELINE_VERSION_CODE)
    p_pre.add_argument("--keystore", type=Path, default=None)
    p_pre.add_argument("--keystore-pass-file", type=Path, default=None)
    p_pre.add_argument("--skip-signing-check", action="store_true")
    p_pre.add_argument("--json", action="store_true")

    p_build = sub.add_parser("build-sealed", help="Build/stage CalVer daemon JAR, APK, RELEASE_META.json & SHA256SUMS")
    p_build.add_argument("--version", default=None)
    p_build.add_argument("--dist-dir", type=Path, default=DEFAULT_DIST_DIR)
    p_build.add_argument("--daemon-jar", type=Path, default=None)
    p_build.add_argument("--apk-path", type=Path, default=None)
    p_build.add_argument("--skip-maven", action="store_true")
    p_build.add_argument("--skip-apk", action="store_true")
    p_build.add_argument("--ephemeral-debug-keystore", action="store_true")
    p_build.add_argument("--json", action="store_true")

    p_ver = sub.add_parser("verify", help="Verify APK, daemon JAR embedded RELEASE_META, SHA256SUMS & hygiene")
    p_ver.add_argument("--dist-dir", type=Path, default=DEFAULT_DIST_DIR)
    p_ver.add_argument("--version", default=None)
    p_ver.add_argument("--allow-unsigned-apk", action="store_true")
    p_ver.add_argument(
        "--sealed",
        action="store_true",
        help="Allow exact owner-sealed APK assets (assets/chaosterm-lock.properties, assets/certs/android-client-mtls.p12) in APKs only",
    )
    p_ver.add_argument("--json", action="store_true")

    p_pub = sub.add_parser("publish-drive", help="Publish flat-latest release to Drive, check --one-way, archive prior")
    p_pub.add_argument("--dist-dir", type=Path, default=DEFAULT_DIST_DIR)
    p_pub.add_argument("--remote", default=DEFAULT_DRIVE_REMOTE)
    p_pub.add_argument("--archive-subdir", default=DEFAULT_ARCHIVE_SUBDIR)
    p_pub.add_argument("--migrate-legacy", action="store_true")
    p_pub.add_argument(
        "--sealed",
        action="store_true",
        help="Allow exact owner-sealed APK assets (assets/chaosterm-lock.properties, assets/certs/android-client-mtls.p12) in APKs only",
    )
    p_pub.add_argument("--dry-run", action="store_true")
    p_pub.add_argument("--json", action="store_true")

    p_upg = sub.add_parser("upgrade-local", help="Supervised daemon upgrade with O_NOFOLLOW + SPKI pin guard")
    p_upg.add_argument("--daemon-jar", type=Path, default=None)
    p_upg.add_argument("--dist-dir", type=Path, default=DEFAULT_DIST_DIR)
    p_upg.add_argument("--release-meta", type=Path, default=None)
    p_upg.add_argument("--home-dir", type=Path, default=None)
    p_upg.add_argument("--config-file", type=Path, default=None)
    p_upg.add_argument("--expected-sha256", default=None)
    p_upg.add_argument("--port", type=int, default=9443)
    p_upg.add_argument("--probe-port", action="store_true")
    p_upg.add_argument("--probe-timeout-seconds", type=float, default=5.0)
    p_upg.add_argument("--skip-spki-guard", action="store_true")
    p_upg.add_argument("--dry-run", action="store_true")
    p_upg.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    try:
        if args.command == "preflight":
            res = run_preflight(
                ROOT,
                version=args.version,
                baseline_version_code=args.baseline_version_code,
                skip_signing_check=args.skip_signing_check,
                keystore_path=args.keystore,
                keystore_pass_file=args.keystore_pass_file,
            )
            _emit(
                res,
                as_json=args.json,
                summary=f"PASS: preflight v{res['version']} (vc={res['version_code']}) JDK={res['jdk_home']}",
            )
            return 0

        if args.command == "build-sealed":
            res = build_sealed_release(
                repo_root=ROOT,
                dist_dir=args.dist_dir,
                version=args.version,
                daemon_jar=args.daemon_jar,
                apk_path=args.apk_path,
                skip_maven=args.skip_maven,
                skip_apk=args.skip_apk,
                ephemeral_debug_keystore=args.ephemeral_debug_keystore,
            )
            _emit(res, as_json=args.json, summary=f"PASS: build-sealed v{res['version']} -> {res['dist_dir']}")
            return 0

        if args.command == "verify":
            res = verify_dist_dir(
                args.dist_dir,
                version=args.version,
                allow_unsigned_apk=args.allow_unsigned_apk,
                sealed=args.sealed,
            )
            _emit(res, as_json=args.json, summary=f"PASS: verify v{res['version']} ({res['verified_count']} files)")
            return 0

        if args.command == "publish-drive":
            res = publish_flat_drive(
                args.dist_dir,
                remote=args.remote,
                archive_subdir=args.archive_subdir,
                migrate_legacy=args.migrate_legacy,
                dry_run=args.dry_run,
                sealed=args.sealed,
            )
            _emit(
                res,
                as_json=args.json,
                summary=f"PASS: publish-drive v{res['version']} -> {res['remote']} (dry_run={res['dry_run']})",
            )
            return 0

        if args.command == "upgrade-local":
            jar_arg = args.daemon_jar
            if jar_arg is None:
                _assert_no_symlink_parents(args.dist_dir, check_self=True)
                jar_arg = _find_single_artifact(args.dist_dir, "chaos-terminal-daemon-v*.jar", "daemon JAR")
            res = upgrade_local_daemon(
                jar_arg,
                release_meta_path=args.release_meta,
                home_dir=args.home_dir,
                config_file=args.config_file,
                expected_sha256=args.expected_sha256,
                verify_spki_pin=not args.skip_spki_guard,
                probe_port=args.probe_port,
                port=args.port,
                probe_timeout_seconds=args.probe_timeout_seconds,
                dry_run=args.dry_run,
            )
            _emit(
                res,
                as_json=args.json,
                summary=f"PASS: upgrade-local v{res['version']} -> {res['dest_jar']} (dry_run={res['dry_run']})",
            )
            return 0
    except (
        OSError,
        RuntimeError,
        ValueError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        zipfile.BadZipFile,
    ) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "command": args.command, "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print(f"[RELEASE-CONTRACT-FAIL] {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
