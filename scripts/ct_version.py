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
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

MAJOR = 4
FALLBACK_VERSION = "4.3.5"
FALLBACK_VERSION_CODE = 31
EPOCH_DAY = date(2026, 1, 1)
MAX_INDEX_PER_DAY = 999
MAX_ANDROID_VERSION_CODE = 2_100_000_000

COMMIT_VERSION_RE = re.compile(r"^(?P<major>[1-9]\d*)\.(?P<date>\d{8})\.(?P<index>\d+)$")
LEGACY_SEMVER_RE = re.compile(r"^(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)$")


def parse_commit_version(raw: str) -> tuple[int, str, int]:
    cleaned = raw.strip()
    if cleaned.startswith("v"):
        cleaned = cleaned[1:]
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
        parse_commit_version(raw)
        return True
    except ValueError:
        return False


def is_supported_release_version(raw: str) -> bool:
    cleaned = raw.strip().lstrip("v")
    return bool(COMMIT_VERSION_RE.fullmatch(cleaned) or LEGACY_SEMVER_RE.fullmatch(cleaned))


def version_to_android_code(version: str) -> int:
    major, date_str, index = parse_commit_version(version)
    d = datetime.strptime(date_str, "%Y%m%d").date()
    days = (d - EPOCH_DAY).days
    if days < 0:
        raise ValueError(f"Date {date_str} precedes epoch {EPOCH_DAY.isoformat()}.")
    code = major * 100_000_000 + days * 1_000 + index
    if code <= 0 or code > MAX_ANDROID_VERSION_CODE:
        raise ValueError(f"Derived Android versionCode {code} out of valid range.")
    return code


def android_code_to_version(code: int) -> str:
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
    is_shallow = _run_git(repo_root, "rev-parse", "--is-shallow-repository")
    if is_shallow.lower() == "true":
        raise RuntimeError("Shallow git clone rejected; run 'git fetch --unshallow' for commit-derived versioning.")
    commit_sha = _run_git(repo_root, "rev-parse", "HEAD")
    head_ts = int(_run_git(repo_root, "show", "-s", "--format=%ct", commit_sha))
    head_dt = datetime.fromtimestamp(head_ts, tz=timezone.utc)
    if not allow_future:
        ref_now = now_utc if now_utc is not None else datetime.now(tz=timezone.utc)
        if head_dt > ref_now:
            raise RuntimeError(
                f"HEAD commit timestamp {head_dt.isoformat()} is in the future relative to {ref_now.isoformat()}."
            )
    date_str = head_dt.strftime("%Y%m%d")
    log_out = _run_git(repo_root, "log", "--first-parent", "--format=%H %ct", commit_sha)
    same_day = 0
    found = False
    for line in log_out.splitlines():
        parts = line.strip().split()
        if len(parts) != 2:
            continue
        sha_i, ts_i = parts[0], int(parts[1])
        dt_i = datetime.fromtimestamp(ts_i, tz=timezone.utc)
        day_i = dt_i.strftime("%Y%m%d")
        if day_i < date_str:
            break
        if day_i == date_str:
            same_day += 1
            if sha_i == commit_sha:
                found = True
    if not found or same_day < 1:
        raise RuntimeError(f"HEAD {commit_sha} is missing from first-parent history for {date_str}.")
    index = same_day - 1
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
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return meta


def verify_release_meta(meta_path: Path) -> dict[str, Any]:
    if not meta_path.is_file() or meta_path.is_symlink():
        raise ValueError(f"RELEASE_META file missing or symlink: {meta_path}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    ver = str(meta.get("version", ""))
    vc = int(meta.get("android_version_code", -1))
    expected_vc = version_to_android_code(ver)
    if vc != expected_vc:
        raise ValueError(f"RELEASE_META versionCode mismatch: {vc} != {expected_vc} for {ver}")
    if android_code_to_version(vc) != ver:
        raise ValueError(f"RELEASE_META bijection check failed for {ver} <-> {vc}")
    return meta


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
    here = Path(__file__).resolve()
    default_root = here.parents[2] if here.parent.name == "version" else here.parents[1]
    p.add_argument("--repo-root", type=Path, default=default_root)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--derive-from-git", action="store_true")
    mode.add_argument("--write-release-meta", type=Path)
    mode.add_argument("--verify-release-meta", type=Path)
    mode.add_argument("--to-version-code", type=str)
    mode.add_argument("--from-version-code", type=int)
    mode.add_argument("--check", action="store_true")
    args = p.parse_args(argv)
    repo_root = args.repo_root.resolve()
    try:
        if args.derive_from_git:
            res: Any = derive_from_git(repo_root)
        elif args.write_release_meta:
            res = write_release_meta(repo_root, args.write_release_meta)
        elif args.verify_release_meta:
            res = verify_release_meta(args.verify_release_meta)
        elif args.to_version_code:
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
