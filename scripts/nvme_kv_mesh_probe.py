#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Non-blocking workstation NVMe KV-tier probe for ChaosTerminal (#3FS-CT-E1).

Reads 0600 O_NOFOLLOW seqlock snapshots in <= 5 total loads (SIGWINCH-safe, zero
ANR during --status-json polling), maps NVMe KV-tier metrics into 4-color mobile
HUD badges, and quarantines symlinked slot dirs, < 16,384 MiB free NVMe space,
> 4,740 MiB VRAM, or single-PC hf3fs RDMA/FUSE daemon mounts.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
import _seqlock_probe_io as _io  # noqa: E402

MAX_VRAM_MIB = 4740
MIN_NVME_FREE_MIB = 16384
DEFAULT_DAILY_TBW_CAP_MIB = 512000
MAX_SEQLOCK_LOADS = _io.MAX_SEQLOCK_LOADS
MAX_SNAPSHOT_BYTES = _io.DEFAULT_MAX_SNAPSHOT_BYTES

BADGE_GREEN_NVME_WARM = "GREEN_NVME_WARM"
BADGE_GREEN_COMPUTE_DIRECT = "GREEN_COMPUTE_DIRECT"
BADGE_AMBER_TBW_OR_DIRTY = "AMBER_TBW_OR_DIRTY"
BADGE_RED_KV_QUARANTINED = "RED_KV_QUARANTINED"


def _safe_float(val: object) -> float | None:
    if type(val) not in (int, float):
        return None
    try:
        fval = float(val)
    except (OverflowError, ValueError):
        return None
    return fval if math.isfinite(fval) else None


def _json_safe_float(val: object, digits: int = 2) -> float:
    fval = _safe_float(val)
    return round(fval, digits) if fval is not None else 0.0


@dataclass(frozen=True)
class NvmeKvMeshStatus:
    badge: str
    slot_hit_ratio: float
    warm_restore_ms: float
    cold_prefill_ms: float
    nvme_used_mib: int
    nvme_free_mib: int
    daily_tbw_mib: int
    craq_dirty_inflight: int
    vram_used_mib: int
    cluster_3fs_mounted: bool
    reason: str

    def to_status_json(self) -> dict[str, Any]:
        warm = _safe_float(self.warm_restore_ms)
        cold = _safe_float(self.cold_prefill_ms)
        speedup = 0.0
        if (
            self.badge != BADGE_RED_KV_QUARANTINED
            and warm is not None
            and cold is not None
            and warm > 0.0
            and cold > 0.0
        ):
            try:
                ratio = cold / warm
            except OverflowError:
                ratio = float("inf")
            if math.isfinite(ratio):
                speedup = round(ratio, 2)
        return {
            "badge": self.badge,
            "slot_hit_ratio": _json_safe_float(self.slot_hit_ratio, 4),
            "warm_restore_ms": _json_safe_float(self.warm_restore_ms, 2),
            "cold_prefill_ms": _json_safe_float(self.cold_prefill_ms, 2),
            "speedup": speedup,
            "nvme_used_mib": self.nvme_used_mib,
            "nvme_free_mib": self.nvme_free_mib,
            "daily_tbw_mib": self.daily_tbw_mib,
            "craq_dirty_inflight": self.craq_dirty_inflight,
            "vram_used_mib": self.vram_used_mib,
            "cluster_3fs_mounted": self.cluster_3fs_mounted,
            "reason": self.reason,
        }


def read_nvme_seqlock_advisory(
    path: str | Path,
    *,
    max_loads: int = MAX_SEQLOCK_LOADS,
) -> dict[str, Any] | None:
    """Read a 0600 regular-file seqlock snapshot in <= 5 total non-blocking loads."""
    try:
        return _io.read_seqlock_snapshot(path, max_bytes=MAX_SNAPSHOT_BYTES, max_loads=max_loads)
    except (_io.SeqlockProbeError, OSError, ValueError):
        return None


def classify_nvme_kv_status(
    *,
    slot_hit_ratio: float,
    warm_restore_ms: float,
    cold_prefill_ms: float,
    nvme_used_mib: int,
    nvme_free_mib: int,
    daily_tbw_mib: int,
    craq_dirty_inflight: int,
    vram_used_mib: int,
    cluster_3fs_mounted: bool,
    slot_dir: str | Path | None = None,
    daily_tbw_cap_mib: int = DEFAULT_DAILY_TBW_CAP_MIB,
) -> NvmeKvMeshStatus:
    """Classify NVMe KV-tier health into a SIGWINCH-safe 4-color HUD badge."""

    def _mk(badge: str, reason: str) -> NvmeKvMeshStatus:
        return NvmeKvMeshStatus(
            badge=badge,
            slot_hit_ratio=slot_hit_ratio,
            warm_restore_ms=warm_restore_ms,
            cold_prefill_ms=cold_prefill_ms,
            nvme_used_mib=nvme_used_mib,
            nvme_free_mib=nvme_free_mib,
            daily_tbw_mib=daily_tbw_mib,
            craq_dirty_inflight=craq_dirty_inflight,
            vram_used_mib=vram_used_mib,
            cluster_3fs_mounted=cluster_3fs_mounted,
            reason=reason,
        )

    if type(cluster_3fs_mounted) is not bool:
        return _mk(BADGE_RED_KV_QUARANTINED, "INVALID_NVME_METRICS")
    if cluster_3fs_mounted:
        return _mk(BADGE_RED_KV_QUARANTINED, "SINGLE_PC_HF3FS_MOUNT_FORBIDDEN")
    if slot_dir is not None:
        slot_str = str(slot_dir)
        if not slot_str or slot_str != slot_str.strip() or _io.has_control_chars(slot_str):
            return _mk(BADGE_RED_KV_QUARANTINED, "SYMLINKED_SLOT_DIR_FORBIDDEN")
        try:
            if _io.has_symlink_ancestor(Path(slot_str)):
                return _mk(BADGE_RED_KV_QUARANTINED, "SYMLINKED_SLOT_DIR_FORBIDDEN")
        except (_io.SeqlockProbeError, OSError, ValueError):
            return _mk(BADGE_RED_KV_QUARANTINED, "SYMLINKED_SLOT_DIR_FORBIDDEN")

    hit_f = _safe_float(slot_hit_ratio)
    warm_f = _safe_float(warm_restore_ms)
    cold_f = _safe_float(cold_prefill_ms)
    if (
        hit_f is None
        or not (0.0 <= hit_f <= 1.0)
        or warm_f is None
        or warm_f < 0.0
        or cold_f is None
        or cold_f < 0.0
        or type(nvme_used_mib) is not int
        or nvme_used_mib < 0
        or type(nvme_free_mib) is not int
        or type(daily_tbw_mib) is not int
        or daily_tbw_mib < 0
        or type(craq_dirty_inflight) is not int
        or craq_dirty_inflight < 0
        or type(vram_used_mib) is not int
        or type(daily_tbw_cap_mib) is not int
        or daily_tbw_cap_mib <= 0
    ):
        return _mk(BADGE_RED_KV_QUARANTINED, "INVALID_NVME_METRICS")
    if nvme_free_mib < MIN_NVME_FREE_MIB:
        return _mk(BADGE_RED_KV_QUARANTINED, "NVME_FREE_SPACE_BELOW_RESERVE")
    if vram_used_mib < 0 or vram_used_mib > MAX_VRAM_MIB:
        return _mk(BADGE_RED_KV_QUARANTINED, "VRAM_CAP_EXCEEDED")
    if craq_dirty_inflight > 0:
        return _mk(BADGE_AMBER_TBW_OR_DIRTY, "CRAQ_DIRTY_INFLIGHT")
    if daily_tbw_mib >= daily_tbw_cap_mib:
        return _mk(BADGE_AMBER_TBW_OR_DIRTY, "DAILY_TBW_BUDGET_REACHED")
    if hit_f > 0.0 and warm_f > 0.0 and cold_f > warm_f:
        return _mk(BADGE_GREEN_NVME_WARM, "NVME_KV_WARM_HIT")
    return _mk(BADGE_GREEN_COMPUTE_DIRECT, "COMPUTE_DIRECT_HEALTHY")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--snapshot", type=Path, required=True, help="Path to 0600 seqlock snapshot file")
    args = ap.parse_args(argv)
    snap = read_nvme_seqlock_advisory(args.snapshot)
    if snap is None:
        print(json.dumps({"ok": False, "badge": BADGE_RED_KV_QUARANTINED, "reason": "SNAPSHOT_UNAVAILABLE"}))
        return 2
    slot_hit_ratio = _io.strict_float(snap, "slot_hit_ratio")
    warm_restore_ms = _io.strict_float(snap, "warm_restore_ms")
    cold_prefill_ms = _io.strict_float(snap, "cold_prefill_ms")
    nvme_used_mib = _io.strict_int(snap, "nvme_used_mib")
    nvme_free_mib = _io.strict_int(snap, "nvme_free_mib")
    daily_tbw_mib = _io.strict_int(snap, "daily_tbw_mib")
    craq_dirty_inflight = _io.strict_int(snap, "craq_dirty_inflight")
    vram_used_mib = _io.strict_int(snap, "vram_used_mib")
    daily_tbw_cap_mib = _io.strict_int(snap, "daily_tbw_cap_mib", DEFAULT_DAILY_TBW_CAP_MIB)
    cluster_3fs_mounted = _io.strict_bool(snap, "cluster_3fs_mounted")
    slot_dir = snap.get("slot_dir")
    if (
        slot_hit_ratio is None
        or warm_restore_ms is None
        or cold_prefill_ms is None
        or nvme_used_mib is None
        or nvme_free_mib is None
        or daily_tbw_mib is None
        or craq_dirty_inflight is None
        or vram_used_mib is None
        or daily_tbw_cap_mib is None
        or cluster_3fs_mounted is None
        or (slot_dir is not None and not isinstance(slot_dir, str))
    ):
        print(json.dumps({"ok": False, "badge": BADGE_RED_KV_QUARANTINED, "reason": "INVALID_SNAPSHOT_SCHEMA"}))
        return 2
    status = classify_nvme_kv_status(
        slot_hit_ratio=slot_hit_ratio,
        warm_restore_ms=warm_restore_ms,
        cold_prefill_ms=cold_prefill_ms,
        nvme_used_mib=nvme_used_mib,
        nvme_free_mib=nvme_free_mib,
        daily_tbw_mib=daily_tbw_mib,
        craq_dirty_inflight=craq_dirty_inflight,
        vram_used_mib=vram_used_mib,
        cluster_3fs_mounted=cluster_3fs_mounted,
        slot_dir=slot_dir,
        daily_tbw_cap_mib=daily_tbw_cap_mib,
    )
    ok = status.badge != BADGE_RED_KV_QUARANTINED
    print(json.dumps({"ok": ok, **status.to_status_json()}, sort_keys=True, ensure_ascii=True))
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
