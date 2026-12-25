#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Non-blocking CodeGraph / ChaosBrain HUD probe for ChaosTerminal (CGR-CT-E1).

Clean-room assimilation of colbymchenry/codegraph v1.6.7 architecture & field hazards
(MIT, Copyright (c) 2026 Colby Mchenry, 0 copied source lines;
main @ 7e146f14258673120bc8bbe4c52489c9c3fbb6c3,
v1.6.7 @ 1dd70eb2f9987e2110f8962557f467f6107a94ae).

Pure Python stdlib; zero AndroidManifest.xml edits; zero SIGWINCH PTY calls.
Reuses scripts/_seqlock_probe_io.py for 0600 O_NOFOLLOW dir_fd-walked seqlock
snapshot reads in <= 5 total loads and maps workstation CodeGraph health into
4-color mobile HUD badges:
  - GREEN_GRAPH_SYNCED
  - BLUE_STEP_ASIDE_REINDEXING
  - AMBER_BORROWED_WORKTREE_OR_CTX_HIGH
  - RED_GRAPH_QUARANTINED
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
import _seqlock_probe_io as _io  # noqa: E402

MAX_SEQLOCK_LOADS = _io.MAX_SEQLOCK_LOADS
MAX_SNAPSHOT_BYTES = _io.DEFAULT_MAX_SNAPSHOT_BYTES
CHARS_PER_TOKEN = 2.25
CTX_HIGH_RATIO = 0.70
WAL_RATIO_CAP = 0.25
WAL_SOFT_CAP_BYTES = 67_108_864
SQLITE_MAGIC = b"SQLite format 3\x00"
LEASE_FILES: tuple[str, ...] = ("writer.pid", "rebuild.pid", "index.lock")

BADGE_GREEN = "GREEN_GRAPH_SYNCED"
BADGE_BLUE = "BLUE_STEP_ASIDE_REINDEXING"
BADGE_AMBER = "AMBER_BORROWED_WORKTREE_OR_CTX_HIGH"
BADGE_RED = "RED_GRAPH_QUARANTINED"

_SUPPORTS_LSTAT_DIRFD = os.lstat in getattr(os, "supports_dir_fd", set())


def read_seqlock_snapshot(
    snapshot_path: Path | str,
    *,
    max_loads: int = MAX_SEQLOCK_LOADS,
) -> dict[str, Any]:
    """Read a 0600 regular-file O_NOFOLLOW seqlock JSON snapshot in <= max_loads attempts."""
    if type(max_loads) is not int or max_loads < 2 or max_loads > MAX_SEQLOCK_LOADS:
        raise _io.SeqlockProbeError(f"max_loads must be in 2..{MAX_SEQLOCK_LOADS}")
    return _io.read_seqlock_snapshot(
        snapshot_path,
        max_bytes=MAX_SNAPSHOT_BYTES,
        max_loads=max_loads,
    )


def _quarantine(reason: str, *, step_aside: bool = False) -> dict[str, Any]:
    return {
        "present": True,
        "quarantine_reason": reason,
        "step_aside": step_aside,
        "wal_ratio": 0.0,
        "wal_bytes": 0,
    }


def _stat_child_regular_nofollow(
    dir_fd: int | None,
    parent_path: Path,
    name: str,
    *,
    check_sqlite_magic: bool = False,
) -> tuple[bool, int, str | None]:
    """Inspect a direct child file without following symlinks. Returns (exists, size, err)."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if o_nofollow == 0 and _io.is_link_or_junction(parent_path / name):
        return True, 0, f"SYMLINK_OR_SPECIAL_{name.upper()}"
    flags = (
        os.O_RDONLY
        | o_nofollow
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        if dir_fd is not None:
            fd = os.open(name, flags, dir_fd=dir_fd)
        else:
            fd = os.open(str(parent_path / name), flags)
    except FileNotFoundError:
        return False, 0, None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENXIO):
            return True, 0, f"SYMLINK_OR_SPECIAL_{name.upper()}"
        return True, 0, f"UNREADABLE_{name.upper()}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return True, 0, f"NON_REGULAR_{name.upper()}"
        if check_sqlite_magic and st.st_size > 0:
            chunks = bytearray()
            while len(chunks) < len(SQLITE_MAGIC):
                part = os.read(fd, len(SQLITE_MAGIC) - len(chunks))
                if not part:
                    break
                chunks.extend(part)
            if bytes(chunks) != SQLITE_MAGIC:
                return True, st.st_size, "INVALID_SQLITE_MAGIC"
        return True, st.st_size, None
    except OSError:
        return True, 0, f"UNREADABLE_{name.upper()}"
    finally:
        os.close(fd)


def _probe_codegraph_dir(codegraph_dir: Path | str | None) -> dict[str, Any]:
    if codegraph_dir is None:
        return {
            "present": False,
            "quarantine_reason": None,
            "step_aside": False,
            "wal_ratio": 0.0,
            "wal_bytes": 0,
        }
    try:
        dir_str = os.fspath(codegraph_dir)
    except TypeError:
        return _quarantine("INVALID_CODEGRAPH_DIR_PATH")
    if (
        not isinstance(dir_str, str)
        or not dir_str
        or "\x00" in dir_str
        or dir_str != dir_str.strip()
        or _io.has_control_chars(dir_str)
    ):
        return _quarantine("INVALID_CODEGRAPH_DIR_PATH")

    try:
        abs_dir = _io._to_abs_path(dir_str)
        if _io.has_symlink_ancestor(abs_dir):
            return _quarantine("SYMLINK_CODEGRAPH_DIR")
    except (_io.SeqlockProbeError, OSError, ValueError):
        return _quarantine("SYMLINK_CODEGRAPH_DIR")

    dir_fd: int | None = None
    try:
        if _io._USE_DIRFD_WALK:
            try:
                dir_fd = _io.open_dir_nofollow(abs_dir)
            except _io.SeqlockProbeError as exc:
                cause = exc.__cause__
                cause_errno = getattr(cause, "errno", None)
                if cause_errno == errno.ENOENT:
                    return {
                        "present": False,
                        "quarantine_reason": None,
                        "step_aside": False,
                        "wal_ratio": 0.0,
                        "wal_bytes": 0,
                    }
                if cause_errno == errno.ENOTDIR:
                    return _quarantine("NON_DIR_CODEGRAPH_PATH")
                return _quarantine("SYMLINK_OR_UNREADABLE_CODEGRAPH_DIR")
            st = os.fstat(dir_fd)
        else:
            if ".." in abs_dir.parts:
                return _quarantine("INVALID_CODEGRAPH_DIR_PATH")
            try:
                st = os.lstat(abs_dir)
            except FileNotFoundError:
                return {
                    "present": False,
                    "quarantine_reason": None,
                    "step_aside": False,
                    "wal_ratio": 0.0,
                    "wal_bytes": 0,
                }
            except (OSError, ValueError):
                return _quarantine("SYMLINK_OR_UNREADABLE_CODEGRAPH_DIR")

        if stat.S_ISLNK(st.st_mode):
            return _quarantine("SYMLINK_CODEGRAPH_DIR")
        if not stat.S_ISDIR(st.st_mode):
            return _quarantine("NON_DIR_CODEGRAPH_PATH")
        if os.name == "posix":
            uid = os.geteuid() if hasattr(os, "geteuid") else os.getuid()
            if st.st_uid != uid:
                return _quarantine("CODEGRAPH_DIR_OWNER_MISMATCH")
            if stat.S_IMODE(st.st_mode) & 0o022:
                return _quarantine("GROUP_OR_WORLD_WRITABLE_DIR")

        step_aside = False
        for lease_name in LEASE_FILES:
            try:
                if dir_fd is not None:
                    if not _SUPPORTS_LSTAT_DIRFD:
                        return _quarantine("DIRFD_LSTAT_UNAVAILABLE", step_aside=step_aside)
                    lst = os.lstat(lease_name, dir_fd=dir_fd)
                else:
                    if _io.is_link_or_junction(abs_dir / lease_name):
                        return _quarantine(f"INVALID_LEASE_{lease_name.upper()}", step_aside=step_aside)
                    lst = os.lstat(abs_dir / lease_name)
            except FileNotFoundError:
                continue
            except OSError:
                return _quarantine(f"UNREADABLE_LEASE_{lease_name.upper()}", step_aside=step_aside)
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                return _quarantine(f"INVALID_LEASE_{lease_name.upper()}", step_aside=step_aside)
            step_aside = True

        db_exists, db_bytes, db_err = _stat_child_regular_nofollow(
            dir_fd, abs_dir, "graph.db", check_sqlite_magic=True
        )
        if db_err is not None:
            return _quarantine(db_err, step_aside=step_aside)
        wal_exists, wal_bytes, wal_err = _stat_child_regular_nofollow(
            dir_fd, abs_dir, "graph.db-wal", check_sqlite_magic=False
        )
        if wal_err is not None:
            return _quarantine(wal_err, step_aside=step_aside)
        wal_ratio = (
            (wal_bytes / max(db_bytes, 1)) if (wal_exists and wal_bytes > 0) else 0.0
        )
        return {
            "present": True,
            "quarantine_reason": None,
            "step_aside": step_aside,
            "db_present": db_exists,
            "wal_ratio": round(wal_ratio, 4),
            "wal_bytes": wal_bytes,
        }
    except (_io.SeqlockProbeError, OSError, ValueError):
        return _quarantine("SYMLINK_OR_UNREADABLE_CODEGRAPH_DIR")
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


def classify_hud_status(
    snapshot: Mapping[str, Any],
    *,
    dir_probe: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Map snapshot + dir probe into a 4-color mobile HUD status payload."""
    dir_info = dict(dir_probe or {})
    if dir_info.get("quarantine_reason"):
        return {
            "badge": BADGE_RED,
            "reason": str(dir_info["quarantine_reason"]),
            "estimated_residual_tokens": 0,
            "ctx_occupancy_ratio": 0.0,
            "wal_ratio": float(dir_info.get("wal_ratio", 0.0)),
            "wal_bytes": int(dir_info.get("wal_bytes", 0)),
            "step_aside": bool(dir_info.get("step_aside", False)),
            "borrowed_worktree": False,
        }

    snap_dict = dict(snapshot)
    ctx_chars = _io.strict_int(snap_dict, "residual_context_chars", 0)
    ctx_budget_tok = _io.strict_int(snap_dict, "context_budget_tokens", 1)
    snap_wal_ratio = _io.strict_float(snap_dict, "wal_ratio", None) if "wal_ratio" in snap_dict else 0.0
    snap_wal_bytes = _io.strict_int(snap_dict, "wal_bytes", None) if "wal_bytes" in snap_dict else 0
    snap_step_aside = _io.strict_bool(snap_dict, "step_aside", False)
    borrowed = _io.strict_bool(snap_dict, "borrowed_worktree", False)
    telemetry_violation = _io.strict_bool(snap_dict, "telemetry_violation", False)

    if (
        ctx_chars is None
        or ctx_chars < 0
        or ctx_budget_tok is None
        or ctx_budget_tok <= 0
        or snap_wal_ratio is None
        or snap_wal_ratio < 0.0
        or snap_wal_bytes is None
        or snap_wal_bytes < 0
        or snap_step_aside is None
        or borrowed is None
        or telemetry_violation is None
    ):
        return {
            "badge": BADGE_RED,
            "reason": "INVALID_SNAPSHOT_METRICS",
            "estimated_residual_tokens": 0,
            "ctx_occupancy_ratio": 0.0,
            "wal_ratio": float(dir_info.get("wal_ratio", 0.0)),
            "wal_bytes": int(dir_info.get("wal_bytes", 0)),
            "step_aside": bool(dir_info.get("step_aside", False)),
            "borrowed_worktree": False,
        }

    dir_wal_ratio = float(dir_info.get("wal_ratio", 0.0))
    dir_wal_bytes = int(dir_info.get("wal_bytes", 0))
    wal_ratio = round(max(dir_wal_ratio, snap_wal_ratio), 4)
    wal_bytes = max(dir_wal_bytes, snap_wal_bytes)
    # Exact integer ceiling for CHARS_PER_TOKEN = 2.25 (= 9/4), avoiding float precision loss/overflow.
    ctx_tokens = ((ctx_chars * 4 + 8) // 9) if ctx_chars > 0 else 0
    if ctx_tokens >= ctx_budget_tok:
        ctx_ratio = 1.0 if ctx_tokens == ctx_budget_tok else round(min(ctx_tokens / ctx_budget_tok, 1e9), 4) if ctx_tokens.bit_length() < 1000 and ctx_budget_tok.bit_length() < 1000 else float(min((ctx_tokens * 10000) // ctx_budget_tok, 10**13)) / 10000.0
    else:
        ctx_ratio = ((ctx_tokens * 10000 + ctx_budget_tok // 2) // ctx_budget_tok) / 10000.0
    step_aside = snap_step_aside or bool(dir_info.get("step_aside", False))

    if telemetry_violation:
        badge, reason = BADGE_RED, "TELEMETRY_OR_POLICY_VIOLATION"
    elif step_aside:
        badge, reason = BADGE_BLUE, "STEP_ASIDE_REINDEXING"
    elif (
        borrowed
        or ctx_ratio >= CTX_HIGH_RATIO
        or wal_ratio >= WAL_RATIO_CAP
        or wal_bytes >= WAL_SOFT_CAP_BYTES
    ):
        badge, reason = BADGE_AMBER, "BORROWED_WORKTREE_OR_CTX_HIGH"
    else:
        badge, reason = BADGE_GREEN, "GRAPH_SYNCED"

    return {
        "badge": badge,
        "reason": reason,
        "estimated_residual_tokens": ctx_tokens,
        "ctx_occupancy_ratio": ctx_ratio,
        "wal_ratio": wal_ratio,
        "wal_bytes": wal_bytes,
        "step_aside": step_aside,
        "borrowed_worktree": borrowed,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ChaosTerminal CodeGraph HUD probe")
    parser.add_argument("--snapshot", type=Path, required=True, help="0600 seqlock JSON path")
    parser.add_argument("--codegraph-dir", type=str, default=None, help="Optional .codegraph dir")
    parser.add_argument("--status-json", action="store_true", help="Emit JSON status payload")
    args = parser.parse_args(argv)

    dir_probe = _probe_codegraph_dir(args.codegraph_dir)
    if dir_probe.get("quarantine_reason"):
        status = classify_hud_status({}, dir_probe=dir_probe)
        rc = 2
    else:
        try:
            snapshot = read_seqlock_snapshot(args.snapshot)
            status = classify_hud_status(snapshot, dir_probe=dir_probe)
            rc = 2 if status["badge"] == BADGE_RED else 0
        except (_io.SeqlockProbeError, OSError, ValueError) as exc:
            status = {
                "badge": BADGE_RED,
                "reason": str(exc),
                "estimated_residual_tokens": 0,
                "ctx_occupancy_ratio": 0.0,
                "wal_ratio": float(dir_probe.get("wal_ratio", 0.0)),
                "wal_bytes": int(dir_probe.get("wal_bytes", 0)),
                "step_aside": bool(dir_probe.get("step_aside", False)),
                "borrowed_worktree": False,
            }
            rc = 2

    if args.status_json:
        print(json.dumps(status, sort_keys=True))
    else:
        print(f"{status['badge']}: {status['reason']}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
