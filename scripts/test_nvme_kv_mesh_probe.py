# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/nvme_kv_mesh_probe.py (#3FS-CT-E1)."""
from __future__ import annotations

import io
import json
import math
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))
import _seqlock_probe_io as io_mod
import nvme_kv_mesh_probe as probe
from test_seqlock_probe_io import fstat_with, write_0600


def _base_kwargs(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = dict(
        slot_hit_ratio=0.85,
        warm_restore_ms=180.0,
        cold_prefill_ms=1440.0,
        nvme_used_mib=12000,
        nvme_free_mib=65536,
        daily_tbw_mib=8192,
        craq_dirty_inflight=0,
        vram_used_mib=4120,
        cluster_3fs_mounted=False,
    )
    data.update(overrides)
    return data


class NvmeKvMeshProbeTest(unittest.TestCase):
    def test_badges_warm_direct_and_amber(self) -> None:
        warm = probe.classify_nvme_kv_status(**_base_kwargs(nvme_free_mib=16384, vram_used_mib=4740))
        self.assertEqual(probe.BADGE_GREEN_NVME_WARM, warm.badge)
        self.assertEqual(8.0, warm.to_status_json()["speedup"])

        overflow = probe.classify_nvme_kv_status(**_base_kwargs(cold_prefill_ms=1e308, warm_restore_ms=1e-100))
        self.assertEqual(0.0, overflow.to_status_json()["speedup"])

        direct = probe.classify_nvme_kv_status(**_base_kwargs(slot_hit_ratio=0.0))
        self.assertEqual(probe.BADGE_GREEN_COMPUTE_DIRECT, direct.badge)

        dirty = probe.classify_nvme_kv_status(**_base_kwargs(craq_dirty_inflight=2))
        self.assertEqual(probe.BADGE_AMBER_TBW_OR_DIRTY, dirty.badge)
        self.assertEqual("CRAQ_DIRTY_INFLIGHT", dirty.reason)

        tbw = probe.classify_nvme_kv_status(**_base_kwargs(daily_tbw_mib=512000))
        self.assertEqual(probe.BADGE_AMBER_TBW_OR_DIRTY, tbw.badge)
        self.assertEqual("DAILY_TBW_BUDGET_REACHED", tbw.reason)

    def test_quarantines_hf3fs_low_free_vram_invalid_and_symlink_dir(self) -> None:
        hf3fs = probe.classify_nvme_kv_status(**_base_kwargs(cluster_3fs_mounted=True))
        self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "SINGLE_PC_HF3FS_MOUNT_FORBIDDEN"), (hf3fs.badge, hf3fs.reason))

        low_free = probe.classify_nvme_kv_status(**_base_kwargs(nvme_free_mib=16383))
        self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "NVME_FREE_SPACE_BELOW_RESERVE"), (low_free.badge, low_free.reason))

        over_vram = probe.classify_nvme_kv_status(**_base_kwargs(vram_used_mib=4741))
        self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "VRAM_CAP_EXCEEDED"), (over_vram.badge, over_vram.reason))

        neg_vram = probe.classify_nvme_kv_status(**_base_kwargs(vram_used_mib=-1))
        self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "VRAM_CAP_EXCEEDED"), (neg_vram.badge, neg_vram.reason))

        bad_bool = probe.classify_nvme_kv_status(**_base_kwargs(vram_used_mib=True))
        self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "INVALID_NVME_METRICS"), (bad_bool.badge, bad_bool.reason))

        bad_nan = probe.classify_nvme_kv_status(**_base_kwargs(warm_restore_ms=float("nan")))
        self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "INVALID_NVME_METRICS"), (bad_nan.badge, bad_nan.reason))
        self.assertTrue(math.isfinite(bad_nan.to_status_json()["warm_restore_ms"]))

        bad_hit_nan = probe.classify_nvme_kv_status(**_base_kwargs(slot_hit_ratio=float("nan")))
        self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "INVALID_NVME_METRICS"), (bad_hit_nan.badge, bad_hit_nan.reason))
        self.assertTrue(math.isfinite(bad_hit_nan.to_status_json()["slot_hit_ratio"]))

        ws_dir = probe.classify_nvme_kv_status(**_base_kwargs(slot_dir="   "))
        self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "SYMLINKED_SLOT_DIR_FORBIDDEN"), (ws_dir.badge, ws_dir.reason))

        csi_dir = probe.classify_nvme_kv_status(**_base_kwargs(slot_dir="slot\x9b"))
        self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "SYMLINKED_SLOT_DIR_FORBIDDEN"), (csi_dir.badge, csi_dir.reason))

        padded_dir = probe.classify_nvme_kv_status(**_base_kwargs(slot_dir="  /tmp/slots  "))
        self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "SYMLINKED_SLOT_DIR_FORBIDDEN"), (padded_dir.badge, padded_dir.reason))

        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp, "real_slots")
            real_dir.mkdir()
            link_dir = Path(tmp, "link_slots")
            try:
                link_dir.symlink_to(real_dir, target_is_directory=True)
            except OSError:
                if os.name != "nt":
                    raise
                return
            sym = probe.classify_nvme_kv_status(**_base_kwargs(slot_dir=link_dir))
            self.assertEqual((probe.BADGE_RED_KV_QUARANTINED, "SYMLINKED_SLOT_DIR_FORBIDDEN"), (sym.badge, sym.reason))

    def test_cli_seqlock_roundtrip_and_security_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap = write_0600(Path(tmp, "nvme_kv.seq"), json.dumps({"seq": 8, **_base_kwargs()}))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = probe.main(["--snapshot", str(snap)])
            self.assertEqual(0, rc)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["ok"])
            self.assertEqual(probe.BADGE_GREEN_NVME_WARM, out["badge"])

            write_0600(snap, json.dumps({"seq": 9, **_base_kwargs()}))
            buf_bad = io.StringIO()
            with mock.patch.object(io_mod, "_read_regular_with_ident", wraps=io_mod._read_regular_with_ident) as spy:
                with redirect_stdout(buf_bad):
                    rc_bad = probe.main(["--snapshot", str(snap)])
                self.assertEqual(5, spy.call_count)
            self.assertEqual(2, rc_bad)
            self.assertEqual(probe.BADGE_RED_KV_QUARANTINED, json.loads(buf_bad.getvalue())["badge"])

            a = json.dumps({"seq": 4, **_base_kwargs()}).encode("utf-8")
            b = json.dumps({"seq": 6, **_base_kwargs()}).encode("utf-8")
            with mock.patch.object(
                io_mod, "_read_regular_with_ident", side_effect=[(a, (1, 1)), (b, (1, 2)), (b, (1, 2))]
            ) as spy2:
                res = probe.read_nvme_seqlock_advisory(snap)
                self.assertIsNotNone(res)
                self.assertEqual(6, res["seq"])
                self.assertEqual(3, spy2.call_count)

            # 400-digit float overflow and 4500-digit integer fail closed (rc=2, no crash)
            for raw in (
                '{"seq": 8, "slot_hit_ratio": ' + ("9" * 400) + ', "warm_restore_ms": 1, "cold_prefill_ms": 2, "nvme_used_mib": 1, "nvme_free_mib": 20000, "daily_tbw_mib": 1, "craq_dirty_inflight": 0, "vram_used_mib": 1, "cluster_3fs_mounted": false}',
                '{"seq": 8, "x": ' + ("9" * 4500) + '}',
            ):
                write_0600(snap, raw)
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(2, probe.main(["--snapshot", str(snap)]))

            write_0600(snap, json.dumps({"seq": 8, **_base_kwargs()}))
            if os.name != "nt":
                real_fstat = os.fstat
                for bad_mode in (0o644, 0o640, 0o700):
                    with mock.patch.object(os, "fstat", side_effect=lambda fd, m=bad_mode: fstat_with(real_fstat, fd, mode=m)):
                        self.assertIsNone(probe.read_nvme_seqlock_advisory(snap))
                with mock.patch.object(os, "fstat", side_effect=lambda fd: fstat_with(real_fstat, fd, nlink=2)):
                    self.assertIsNone(probe.read_nvme_seqlock_advisory(snap))
                if hasattr(os, "geteuid"):
                    with mock.patch.object(os, "geteuid", return_value=os.geteuid() + 1):
                        self.assertIsNone(probe.read_nvme_seqlock_advisory(snap))

            big = write_0600(Path(tmp, "big.seq"), json.dumps({"seq": 2, "pad": "x" * 17000}))
            self.assertIsNone(probe.read_nvme_seqlock_advisory(big))

            write_0600(snap, '{"seq": 8, "slot_hit_ratio": NaN}')
            self.assertIsNone(probe.read_nvme_seqlock_advisory(snap))


if __name__ == "__main__":
    unittest.main()
