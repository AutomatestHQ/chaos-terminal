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


def read_seqlock_advisory(path: str | Path, *, max_loads: int = MAX_SEQLOCK_LOADS) -> dict[str, Any] | None:
    """Read a 0600 regular-file seqlock snapshot in <= 5 loads without blocking."""
    target = Path(path)
    if target.is_symlink() or not target.exists():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    bounded = max(1, min(max_loads, MAX_SEQLOCK_LOADS))
    for _ in range(bounded):
        try:
            fd = os.open(target, flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 16384:
                return None
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                return None
            if stat.S_IMODE(st.st_mode) & 0o077:
                return None
            raw = os.read(fd, 16384)
        finally:
            os.close(fd)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        seq = int(obj.get("seq", -1))
        if seq >= 0 and seq % 2 == 0:
            return obj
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--snapshot", type=Path, required=True, help="Path to 0600 seqlock snapshot file")
    args = ap.parse_args(argv)
    snap = read_seqlock_advisory(args.snapshot)
    if snap is None:
        print(json.dumps({"ok": False, "badge": BADGE_RED_QUARANTINED, "reason": "SNAPSHOT_UNAVAILABLE"}))
        return 2
    status = classify_mesh_endpoint(
        bind_host=str(snap.get("bind_host", "127.0.0.1")),
        port=int(snap.get("port", 18080)),
        has_mtls_or_bearer=bool(snap.get("has_mtls_or_bearer", True)),
        explicit_ngl=bool(snap.get("explicit_ngl", True)),
        native_mtp=bool(snap.get("native_mtp", True)),
        external_drafter=bool(snap.get("external_drafter", False)),
        vram_used_mib=int(snap.get("vram_used_mib", 0)),
        tok_per_s=float(snap.get("tok_per_s", 0.0)),
        last_exit_code=int(snap.get("last_exit_code", 0)),
    )
    ok = status.badge != BADGE_RED_QUARANTINED
    print(json.dumps({"ok": ok, **status.to_status_json()}, sort_keys=True))
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
