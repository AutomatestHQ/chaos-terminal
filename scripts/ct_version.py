#!/usr/bin/env python3
"""ChaosEngine-compatible commit-derived versioning for ChaosTerminal.

Format: <MAJOR>.<YYYYMMDD>.<INDEX> (UTC committer date, --first-parent order).
Invertible Android versionCode bijection (fits signed 32-bit int <= 2,100,000,000):
    versionCode = MAJOR * 100_000_000 + utc_days_since_2026_01_01 * 1_000 + INDEX
"""

from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any
import zipfile

MAJOR = 4
FALLBACK_VERSION = "4.3.5"
FALLBACK_VERSION_CODE = 31
EPOCH_DAY = date(2026, 1, 1)
MAX_INDEX_PER_DAY = 999
MAX_DAYS_SINCE_EPOCH = 99_999
MAX_ANDROID_VERSION_CODE = 2_100_000_000
MAX_META_BYTES = 65_536
EMBEDDED_META_JAR_ENTRY = "META-INF/chaos-terminal/release-meta.json"

COMMIT_VERSION_RE = re.compile(r"^(?P<major>[1-9]\d*)\.(?P<date>\d{8})\.(?P<index>0|[1-9]\d*)$", re.ASCII)
LEGACY_SEMVER_RE = re.compile(r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)$", re.ASCII)


def _strip_optional_v_prefix(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("v"):
        return cleaned[1:]
    return cleaned


def parse_commit_version(raw: str) -> tuple[int, str, int]:
    if not isinstance(raw, str):
        raise ValueError(f"Invalid commit-derived version {raw!r}; expected str.")
    cleaned = _strip_optional_v_prefix(raw)
    m = COMMIT_VERSION_RE.fullmatch(cleaned)
    if not m:
        raise ValueError(f"Invalid commit-derived version {raw!r}; expected <MAJOR>.<YYYYMMDD>.<INDEX>.")
    major = int(m.group("major"))
    date_str = m.group("date")
    index = int(m.group("index"))
    if index < 0 or index > MAX_INDEX_PER_DAY:
        raise ValueError(f"Commit index {index} out of range 0..{MAX_INDEX_PER_DAY}.")
    datetime.strptime(date_str, "%Y%m%d")
    return major, date_str, index


def is_commit_version(raw: str) -> bool:
    try:
        version_to_android_code(raw)
        return True
    except ValueError:
        return False


def is_supported_release_version(raw: str) -> bool:
    if not isinstance(raw, str):
        return False
    cleaned = _strip_optional_v_prefix(raw)
    if COMMIT_VERSION_RE.fullmatch(cleaned):
        return is_commit_version(cleaned)
    return bool(LEGACY_SEMVER_RE.fullmatch(cleaned))


def version_to_android_code(version: str) -> int:
    major, date_str, index = parse_commit_version(version)
    d = datetime.strptime(date_str, "%Y%m%d").date()
    days = (d - EPOCH_DAY).days
    if days < 0 or days > MAX_DAYS_SINCE_EPOCH:
        raise ValueError(
            f"Date {date_str} outside supported epoch window ({EPOCH_DAY.isoformat()} + 0..{MAX_DAYS_SINCE_EPOCH} days)."
        )
    code = major * 100_000_000 + days * 1_000 + index
    if code <= 0 or code > MAX_ANDROID_VERSION_CODE:
        raise ValueError(f"Derived Android versionCode {code} out of valid range.")
    return code


def android_code_to_version(code: int) -> str:
    if isinstance(code, bool) or not isinstance(code, int):
        raise ValueError(f"Invalid Android versionCode {code!r}; expected int.")
    if code <= 0 or code > MAX_ANDROID_VERSION_CODE:
        raise ValueError(f"Invalid Android versionCode {code}.")
    major = code // 100_000_000
    rem = code % 100_000_000
    days = rem // 1_000
    index = rem % 1_000
    if major < 1 or index > MAX_INDEX_PER_DAY:
        raise ValueError(f"Android versionCode {code} is not a bijective commit-derived code.")
    d = date.fromordinal(EPOCH_DAY.toordinal() + days)
    return f"{major}.{d.strftime('%Y%m%d')}.{index}"


def _run_git(repo_root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def derive_from_git(
    repo_root: Path,
    *,
    major: int = MAJOR,
    now_utc: datetime | None = None,
    allow_future: bool = False,
) -> dict[str, Any]:
    if isinstance(major, bool) or not isinstance(major, int) or major < 1:
        raise ValueError(f"major must be a positive integer, got {major!r}.")
    if now_utc is not None and now_utc.tzinfo is None:
        raise ValueError("now_utc must be timezone-aware.")
    is_shallow = _run_git(repo_root, "rev-parse", "--is-shallow-repository")
    if is_shallow.lower() == "true":
        raise RuntimeError("Shallow git clone rejected; run 'git fetch --unshallow' for commit-derived versioning.")
    commit_sha = _run_git(repo_root, "rev-parse", "HEAD")
    head_ts = int(_run_git(repo_root, "show", "-s", "--format=%ct", commit_sha))
    head_dt = datetime.fromtimestamp(head_ts, tz=timezone.utc)
    if not allow_future:
        ref_now = now_utc.astimezone(timezone.utc) if now_utc is not None else datetime.now(tz=timezone.utc)
        if head_dt > ref_now:
            raise RuntimeError(
                f"HEAD commit timestamp {head_dt.isoformat()} is in the future relative to {ref_now.isoformat()}."
            )
    date_str = head_dt.strftime("%Y%m%d")
    log_out = _run_git(
        repo_root,
        "log",
        "--first-parent",
        "--reverse",
        "--format=%H %ct",
        commit_sha,
    )
    same_day: list[str] = []
    for line in log_out.splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            sha_i, ts_i = parts[0], int(parts[1])
            dt_i = datetime.fromtimestamp(ts_i, tz=timezone.utc)
            if dt_i.strftime("%Y%m%d") == date_str:
                same_day.append(sha_i)
    if commit_sha not in same_day:
        raise RuntimeError(f"HEAD commit {commit_sha} not found in same-day --first-parent log for {date_str}.")
    index = same_day.index(commit_sha)
    if index > MAX_INDEX_PER_DAY:
        raise RuntimeError(f"Commit index {index} exceeds {MAX_INDEX_PER_DAY} for {date_str}.")
    version = f"{major}.{date_str}.{index}"
    return {
        "schema_version": 1,
        "version": version,
        "release_tag": f"v{version}",
        "commit_sha": commit_sha,
        "commit_utc": head_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "android_version_code": version_to_android_code(version),
        "fallback_version": FALLBACK_VERSION,
        "fallback_version_code": FALLBACK_VERSION_CODE,
        "derived_from": "git_first_parent_utc",
    }


def write_release_meta(repo_root: Path, out_path: Path, **kwargs: Any) -> dict[str, Any]:
    meta = derive_from_git(repo_root, **kwargs)
    if out_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink RELEASE_META path: {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(str(out_path), flags, 0o600)
    except OSError as exc:
        raise ValueError(f"Refusing to write RELEASE_META path (symlink, FIFO, or open error): {out_path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing to write non-regular RELEASE_META path: {out_path}")
        os.ftruncate(fd, 0)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(payload)
    finally:
        if fd >= 0:
            os.close(fd)
    return meta


def _read_regular_file_nofollow(path: Path, max_bytes: int = MAX_META_BYTES) -> bytes:
    if path.is_symlink():
        raise ValueError(f"RELEASE_META symlink rejected: {path}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"RELEASE_META file missing or unreadable: {path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"RELEASE_META is not a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"RELEASE_META exceeds {max_bytes} bytes: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError(f"RELEASE_META exceeds {max_bytes} bytes: {path}")
            return raw
    finally:
        if fd >= 0:
            os.close(fd)


def _parse_json_object_no_duplicates(raw_text: str) -> dict[str, Any]:
    def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key in RELEASE_META: {k!r}")
            out[k] = v
        return out

    def _reject_const(token: str) -> Any:
        raise ValueError(f"Non-standard JSON constant rejected in RELEASE_META: {token!r}")

    parsed = json.loads(raw_text, object_pairs_hook=_reject_dups, parse_constant=_reject_const)
    if not isinstance(parsed, dict):
        raise ValueError("RELEASE_META must be a JSON object")
    return parsed


def _read_and_verify_release_meta(meta_path: Path) -> tuple[dict[str, Any], bytes]:
    raw = _read_regular_file_nofollow(meta_path)
    meta = _parse_json_object_no_duplicates(raw.decode("utf-8"))
    ver = meta.get("version")
    if not isinstance(ver, str) or ver.strip().startswith("v"):
        raise ValueError(f"RELEASE_META missing canonical non-'v' string version: {meta_path}")
    vc = meta.get("android_version_code")
    if isinstance(vc, bool) or not isinstance(vc, int):
        raise ValueError(f"RELEASE_META android_version_code must be an integer: {vc!r}")
    expected_vc = version_to_android_code(ver)
    if vc != expected_vc:
        raise ValueError(f"RELEASE_META versionCode mismatch: {vc} != {expected_vc} for {ver}")
    if android_code_to_version(vc) != ver:
        raise ValueError(f"RELEASE_META bijection check failed for {ver} <-> {vc}")
    return meta, raw


def verify_release_meta(meta_path: Path) -> dict[str, Any]:
    meta, _ = _read_and_verify_release_meta(meta_path)
    return meta


def embed_release_meta_in_jar(jar_path: Path, meta_path: Path) -> dict[str, Any]:
    meta, meta_bytes = _read_and_verify_release_meta(meta_path)
    if jar_path.is_symlink():
        raise ValueError(f"Target JAR must be a regular non-symlink file: {jar_path}")
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        jar_fd = os.open(str(jar_path), open_flags)
    except OSError as exc:
        raise ValueError(f"Target JAR must be a regular non-symlink file: {jar_path}") from exc
    tmp_path: Path | None = None
    try:
        st = os.fstat(jar_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Target JAR must be a regular non-symlink file: {jar_path}")
        orig_mode = stat.S_IMODE(st.st_mode) & 0o777
        with os.fdopen(jar_fd, "rb") as jar_fh:
            jar_fd = -1
            with tempfile.NamedTemporaryFile(
                dir=jar_path.parent,
                delete=False,
                prefix=".embed-meta-",
                suffix=".jar",
            ) as tmp_fh:
                tmp_path = Path(tmp_fh.name)
                with (
                    zipfile.ZipFile(jar_fh, "r") as zin,
                    zipfile.ZipFile(tmp_fh, "w") as zout,
                ):
                    for info in zin.infolist():
                        if info.filename == EMBEDDED_META_JAR_ENTRY:
                            continue
                        data = zin.read(info)
                        if info.filename == "META-INF/MANIFEST.MF":
                            manifest_text = data.decode("utf-8")
                            updated_lines: list[str] = []
                            saw_impl_ver = False
                            for line in manifest_text.splitlines():
                                if line.startswith("Implementation-Version:"):
                                    updated_lines.append(f"Implementation-Version: {meta['version']}")
                                    saw_impl_ver = True
                                else:
                                    updated_lines.append(line)
                            if not saw_impl_ver:
                                if updated_lines and updated_lines[-1] == "":
                                    updated_lines.insert(-1, f"Implementation-Version: {meta['version']}")
                                else:
                                    updated_lines.append(f"Implementation-Version: {meta['version']}")
                            data = ("\r\n".join(updated_lines) + "\r\n").encode("utf-8")
                        out_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                        out_info.compress_type = info.compress_type
                        out_info.create_system = info.create_system
                        out_info.external_attr = info.external_attr
                        out_info.extra = info.extra
                        out_info.comment = info.comment
                        zout.writestr(out_info, data)
                    meta_info = zipfile.ZipInfo(EMBEDDED_META_JAR_ENTRY, date_time=(1980, 1, 1, 0, 0, 0))
                    meta_info.compress_type = zipfile.ZIP_DEFLATED
                    meta_info.create_system = 0
                    meta_info.external_attr = 0o644 << 16
                    zout.writestr(meta_info, meta_bytes)
                tmp_fh.flush()
                if os.name != "nt":
                    os.fchmod(tmp_fh.fileno(), orig_mode)
                os.fsync(tmp_fh.fileno())
        os.replace(tmp_path, jar_path)
        tmp_path = None
    finally:
        if jar_fd >= 0:
            os.close(jar_fd)
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return {
        "jar_path": str(jar_path),
        "entry": EMBEDDED_META_JAR_ENTRY,
        "version": meta["version"],
        "date_time": "1980-01-01T00:00:00Z",
    }


def _plist_contains_xcode_macro(obj: Any) -> bool:
    if isinstance(obj, str):
        return "$(" in obj
    if isinstance(obj, dict):
        return any(_plist_contains_xcode_macro(k) or _plist_contains_xcode_macro(v) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_plist_contains_xcode_macro(v) for v in obj)
    return False


def stamp_ios_plist(
    repo_root: Path,
    plist_path: Path,
    meta_path: Path | None = None,
) -> dict[str, Any]:
    if meta_path is not None:
        meta = verify_release_meta(meta_path)
    else:
        meta = derive_from_git(repo_root)
    if plist_path.is_symlink():
        raise ValueError(f"iOS Info.plist symlink rejected: {plist_path}")
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(str(plist_path), open_flags)
    except OSError as exc:
        raise ValueError(f"iOS Info.plist missing or unreadable: {plist_path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"iOS Info.plist is not a regular file: {plist_path}")
        if st.st_size > MAX_META_BYTES:
            raise ValueError(f"iOS Info.plist exceeds {MAX_META_BYTES} bytes: {plist_path}")
        orig_mode = stat.S_IMODE(st.st_mode) & 0o777
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(MAX_META_BYTES + 1)
            if len(raw) > MAX_META_BYTES:
                raise ValueError(f"iOS Info.plist exceeds {MAX_META_BYTES} bytes: {plist_path}")
    finally:
        if fd >= 0:
            os.close(fd)
    plist = plistlib.loads(raw)
    if not isinstance(plist, dict):
        raise ValueError(f"iOS Info.plist root must be a dictionary: {plist_path}")
    if _plist_contains_xcode_macro(plist):
        raise ValueError(f"iOS Info.plist contains forbidden Xcode $(...) macros: {plist_path}")
    if "CFBundleExecutable" in plist:
        raise ValueError(f"iOS Info.plist must omit CFBundleExecutable (owned by xtool): {plist_path}")
    if plist.get("DTPlatformName") != "iphoneos":
        raise ValueError(
            f"iOS Info.plist must declare DTPlatformName='iphoneos', got {plist.get('DTPlatformName')!r}"
        )
    if plist.get("CFBundleIdentifier") != "io.shafthq.chaosterm.ios":
        raise ValueError(
            f"iOS Info.plist must declare CFBundleIdentifier='io.shafthq.chaosterm.ios', got {plist.get('CFBundleIdentifier')!r}"
        )
    if plist.get("CFBundleDisplayName") != "Chaos Terminal":
        raise ValueError(
            f"iOS Info.plist must declare CFBundleDisplayName='Chaos Terminal', got {plist.get('CFBundleDisplayName')!r}"
        )
    version = str(meta["version"])
    version_code = str(meta["android_version_code"])
    plist["CFBundleShortVersionString"] = version
    plist["CFBundleVersion"] = version_code
    encoded = plistlib.dumps(plist, fmt=plistlib.FMT_XML, sort_keys=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=plist_path.parent,
            delete=False,
            prefix=".stamp-plist-",
            suffix=".plist",
        ) as tmp_fh:
            tmp_path = Path(tmp_fh.name)
            tmp_fh.write(encoded)
            tmp_fh.flush()
            if os.name != "nt":
                os.fchmod(tmp_fh.fileno(), orig_mode)
            os.fsync(tmp_fh.fileno())
        os.replace(tmp_path, plist_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return {
        "plist_path": str(plist_path),
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version_code,
        "DTPlatformName": "iphoneos",
    }


def check_derived(repo_root: Path) -> dict[str, Any]:
    meta = derive_from_git(repo_root)
    vc = int(meta["android_version_code"])
    if vc <= FALLBACK_VERSION_CODE:
        raise ValueError(f"Derived Android versionCode {vc} is not greater than fallback {FALLBACK_VERSION_CODE}.")
    if android_code_to_version(vc) != meta["version"]:
        raise ValueError(f"Bijection check failed for {meta['version']} <-> {vc}")
    return meta


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="ChaosTerminal commit-derived CalVer helper.")
    p.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    p.add_argument("--meta", type=Path, default=None, help="Optional RELEASE_META.json path for --stamp-ios-plist.")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--derive-from-git", action="store_true")
    mode.add_argument("--write-release-meta", type=Path)
    mode.add_argument("--verify-release-meta", type=Path)
    mode.add_argument("--embed-in-jar", nargs=2, metavar=("JAR", "META"))
    mode.add_argument("--stamp-ios-plist", type=Path)
    mode.add_argument("--to-version-code", type=str)
    mode.add_argument("--from-version-code", type=int)
    mode.add_argument("--check", action="store_true")
    args = p.parse_args(argv)
    repo_root = args.repo_root.expanduser().resolve()
    try:
        if args.derive_from_git:
            res: Any = derive_from_git(repo_root)
        elif args.write_release_meta:
            res = write_release_meta(repo_root, args.write_release_meta)
        elif args.verify_release_meta:
            res = verify_release_meta(args.verify_release_meta)
        elif args.embed_in_jar:
            res = embed_release_meta_in_jar(Path(args.embed_in_jar[0]), Path(args.embed_in_jar[1]))
        elif args.stamp_ios_plist:
            res = stamp_ios_plist(repo_root, args.stamp_ios_plist, args.meta)
        elif args.to_version_code is not None:
            res = {"version": args.to_version_code, "android_version_code": version_to_android_code(args.to_version_code)}
        elif args.check:
            res = check_derived(repo_root)
        else:
            res = {"android_version_code": args.from_version_code, "version": android_code_to_version(args.from_version_code)}
    except Exception as exc:
        print(f"[ct-version] ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
