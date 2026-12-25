#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Non-blocking workstation inference mesh probe for ChaosTerminal (#NSP-CT-E1).

Reads 0600 O_NOFOLLOW seqlock snapshots in <= 5 loads (zero ANR / zero SIGWINCH
stall during --status-json polling), maps native MTP vs speculative decode
cadence into 4-color mobile terminal status badges, and quarantines
unauthenticated :18092 inference doors or missing -ngl CPU fallbacks.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

EXIT_YIELD_NATIVE = 75
MAX_VRAM_MIB = 4740
MAX_SEQLOCK_LOADS = 5
MAX_SNAPSHOT_BYTES = 16384
FORBIDDEN_UNAUTH_PORTS = frozenset({18092})

BADGE_GREEN_NATIVE_MTP = "GREEN_NATIVE_MTP"
BADGE_GREEN_SPLICE = "GREEN_SPLICE"
BADGE_AMBER_YIELD_75 = "AMBER_YIELD_75"
BADGE_RED_QUARANTINED = "RED_QUARANTINED"


@dataclass(frozen=True)
class MeshInferenceStatus:
    badge: str
    mode: str
    tok_per_s: float
    vram_used_mib: int
    native_mtp: bool
    reason: str

    def to_status_json(self) -> dict[str, Any]:
        return {
            "badge": self.badge,
            "mode": self.mode,
            "tok_per_s": round(self.tok_per_s, 2),
            "vram_used_mib": self.vram_used_mib,
            "native_mtp": self.native_mtp,
            "reason": self.reason,
        }


def _has_symlink_ancestor(target: Path) -> bool:
    cur = target if target.is_absolute() else (Path.cwd() / target)
    darwin_firmlinks = {Path("/var"), Path("/tmp"), Path("/etc")} if sys.platform == "darwin" else set()
    if cur.is_symlink():
        return True
    for anc in cur.parents:
        if anc in darwin_firmlinks:
            continue
        if anc.is_symlink():
            return True
    return False


def _read_regular_0600_bounded(target: Path) -> bytes | None:
    if _has_symlink_ancestor(target):
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(target, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SNAPSHOT_BYTES:
            return None
        if os.name != "nt":
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                return None
            if stat.S_IMODE(st.st_mode) != 0o600:
                return None
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, MAX_SNAPSHOT_BYTES - total + 1)
            if not buf:
                break
            total += len(buf)
            if total > MAX_SNAPSHOT_BYTES:
                return None
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _parse_even_seq_object(raw: bytes) -> tuple[dict[str, Any], int] | None:
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(obj, dict):
        return None
    seq = obj.get("seq")
    if type(seq) is not int or seq < 0 or seq % 2 != 0:
        return None
    return obj, seq


def read_seqlock_advisory(path: str | Path, *, max_loads: int = MAX_SEQLOCK_LOADS) -> dict[str, Any] | None:
    """Read a 0600 regular-file seqlock snapshot in <= 5 non-blocking loads (double-read verified)."""
    target = Path(path)
    bounded = max(1, min(max_loads, MAX_SEQLOCK_LOADS))
    for _ in range(bounded):
        raw_a = _read_regular_0600_bounded(target)
        if raw_a is None:
            return None
        parsed_a = _parse_even_seq_object(raw_a)
        if parsed_a is None:
            continue
        obj_a, seq_a = parsed_a
        raw_b = _read_regular_0600_bounded(target)
        if raw_b is None:
            return None
        if raw_b != raw_a:
            continue
        parsed_b = _parse_even_seq_object(raw_b)
        if parsed_b is not None and parsed_b[1] == seq_a:
            return obj_a
    return None


def classify_mesh_endpoint(
    *,
    bind_host: str,
    port: int,
    has_mtls_or_bearer: bool,
    explicit_ngl: bool,
    native_mtp: bool,
    external_drafter: bool,
    vram_used_mib: int,
    tok_per_s: float,
    last_exit_code: int = 0,
) -> MeshInferenceStatus:
    """Classify workstation inference health into a SIGWINCH-safe HUD badge."""
    is_loopback = bind_host in ("127.0.0.1", "::1", "localhost")
    if (port in FORBIDDEN_UNAUTH_PORTS or not is_loopback) and not has_mtls_or_bearer:
        return MeshInferenceStatus(
            BADGE_RED_QUARANTINED, "quarantined", 0.0, vram_used_mib, native_mtp, "UNAUTH_SPLICE_DOOR_DETECTED"
        )
    if not explicit_ngl:
        return MeshInferenceStatus(
            BADGE_RED_QUARANTINED, "quarantined", tok_per_s, vram_used_mib, native_mtp, "CPU_FALLBACK_MISSING_NGL"
        )
    if vram_used_mib < 0 or vram_used_mib > MAX_VRAM_MIB:
        return MeshInferenceStatus(
            BADGE_RED_QUARANTINED, "quarantined", tok_per_s, vram_used_mib, native_mtp, "VRAM_CAP_EXCEEDED"
        )
    if native_mtp and external_drafter:
        return MeshInferenceStatus(
            BADGE_RED_QUARANTINED, "quarantined", tok_per_s, vram_used_mib, native_mtp, "DOUBLE_SPECULATION_MTP_CONFLICT"
        )
    if not math.isfinite(tok_per_s) or tok_per_s < 0.0:
        return MeshInferenceStatus(
            BADGE_RED_QUARANTINED, "quarantined", 0.0, vram_used_mib, native_mtp, "INVALID_THROUGHPUT"
        )
    if last_exit_code == EXIT_YIELD_NATIVE:
        return MeshInferenceStatus(
            BADGE_AMBER_YIELD_75, "native", tok_per_s, vram_used_mib, native_mtp, "DO_NO_HARM_YIELD_75"
        )
    if native_mtp:
        return MeshInferenceStatus(
            BADGE_GREEN_NATIVE_MTP, "native", tok_per_s, vram_used_mib, True, "NATIVE_MTP_ACTIVE"
        )
    return MeshInferenceStatus(
        BADGE_GREEN_SPLICE, "splice", tok_per_s, vram_used_mib, False, "COMPOSITOR_HEALTHY"
    )


def _strict_int(snap: dict[str, Any], key: str, default: int) -> int | None:
    if key not in snap:
        return default
    val = snap[key]
    return val if type(val) is int else None


def _strict_float(snap: dict[str, Any], key: str, default: float) -> float | None:
    if key not in snap:
        return default
    val = snap[key]
    return float(val) if type(val) in (int, float) else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--snapshot", type=Path, required=True, help="Path to 0600 seqlock snapshot file")
    args = ap.parse_args(argv)
    snap = read_seqlock_advisory(args.snapshot)
    if snap is None:
        print(json.dumps({"ok": False, "badge": BADGE_RED_QUARANTINED, "reason": "SNAPSHOT_UNAVAILABLE"}))
        return 2
    bind_host = snap.get("bind_host", "127.0.0.1")
    port = _strict_int(snap, "port", 18080)
    vram_used_mib = _strict_int(snap, "vram_used_mib", 0)
    tok_per_s = _strict_float(snap, "tok_per_s", 0.0)
    last_exit_code = _strict_int(snap, "last_exit_code", 0)
    if (
        not isinstance(bind_host, str)
        or port is None
        or vram_used_mib is None
        or tok_per_s is None
        or last_exit_code is None
        or ("native_mtp" in snap and type(snap["native_mtp"]) is not bool)
        or ("external_drafter" in snap and type(snap["external_drafter"]) is not bool)
    ):
        print(json.dumps({"ok": False, "badge": BADGE_RED_QUARANTINED, "reason": "INVALID_SNAPSHOT_SCHEMA"}))
        return 2
    # Fail closed on missing or non-boolean security flags (strict `is True` required)
    has_mtls_or_bearer = snap.get("has_mtls_or_bearer") is True
    explicit_ngl = snap.get("explicit_ngl") is True
    native_mtp = snap.get("native_mtp") is True
    external_drafter = snap.get("external_drafter") is True
    status = classify_mesh_endpoint(
        bind_host=bind_host,
        port=port,
        has_mtls_or_bearer=has_mtls_or_bearer,
        explicit_ngl=explicit_ngl,
        native_mtp=native_mtp,
        external_drafter=external_drafter,
        vram_used_mib=vram_used_mib,
        tok_per_s=tok_per_s,
        last_exit_code=last_exit_code,
    )
    ok = status.badge != BADGE_RED_QUARANTINED
    print(json.dumps({"ok": ok, **status.to_status_json()}, sort_keys=True))
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
