"""Unit tests for scripts/inference_mesh_probe.py (#NSP-CT-E1)."""
from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_MOD_PATH = Path(__file__).resolve().parent / "inference_mesh_probe.py"
_SPEC = importlib.util.spec_from_file_location("inference_mesh_probe", _MOD_PATH)
assert _SPEC is not None and _SPEC.loader is not None
probe = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = probe
_SPEC.loader.exec_module(probe)


def _write_0600(path: Path, payload: str) -> Path:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload.encode("utf-8"))
    finally:
        os.close(fd)
    return path


class InferenceMeshProbeTest(unittest.TestCase):
    def test_seqlock_advisory_enforces_0600_uid_bounds_and_double_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = _write_0600(
                Path(tmp, "mesh.seq"),
                json.dumps({"seq": 4, "vram_used_mib": 4120, "tok_per_s": 138.4}),
            )
            self.assertEqual(4120, probe.read_seqlock_advisory(p)["vram_used_mib"])

            # Non-0600 mode rejected on POSIX without creating any world-readable file on disk
            if os.name != "nt":
                real_fstat = os.fstat

                def _fstat_with_mode(fd: int, mode: int) -> os.stat_result:
                    st = real_fstat(fd)
                    vals = list(st)
                    vals[stat.ST_MODE] = stat.S_IFREG | mode
                    return os.stat_result(vals)

                for bad_mode in (0o644, 0o640, 0o700):
                    with mock.patch.object(os, "fstat", side_effect=lambda fd, m=bad_mode: _fstat_with_mode(fd, m)):
                        self.assertIsNone(probe.read_seqlock_advisory(p))

                # Owner UID mismatch rejected
                if hasattr(os, "getuid"):
                    with mock.patch.object(os, "getuid", return_value=os.getuid() + 1):
                        self.assertIsNone(probe.read_seqlock_advisory(p))

            # Odd, boolean, float seq and non-dict JSON rejected
            for bad_payload in (
                json.dumps({"seq": 5, "vram_used_mib": 4120}),
                json.dumps({"seq": True, "vram_used_mib": 4120}),
                json.dumps({"seq": 2.0, "vram_used_mib": 4120}),
                json.dumps([1, 2, 3]),
            ):
                _write_0600(p, bad_payload)
                self.assertIsNone(probe.read_seqlock_advisory(p, max_loads=2))

            # Oversized (> 16 KiB) file rejected
            big = _write_0600(Path(tmp, "big.seq"), json.dumps({"seq": 2, "pad": "x" * 17000}))
            self.assertIsNone(probe.read_seqlock_advisory(big))

            # Direct symlink and symlinked parent directory both rejected
            _write_0600(p, json.dumps({"seq": 4, "vram_used_mib": 4120}))
            link = Path(tmp, "mesh.link")
            try:
                link.symlink_to(p)
            except OSError:
                if os.name != "nt":
                    raise
            else:
                self.assertIsNone(probe.read_seqlock_advisory(link))
                real_sub = Path(tmp, "real_sub")
                real_sub.mkdir()
                _write_0600(real_sub / "mesh.seq", json.dumps({"seq": 4, "vram_used_mib": 4120}))
                link_dir = Path(tmp, "link_sub")
                link_dir.symlink_to(real_sub, target_is_directory=True)
                self.assertIsNone(probe.read_seqlock_advisory(link_dir / "mesh.seq"))

            # Double-read seqlock retries torn JSON/changed read and converges on matching even seq
            torn = b'{"seq": 2'
            old = json.dumps({"seq": 2, "vram_used_mib": 100}).encode("utf-8")
            stable = json.dumps({"seq": 4, "vram_used_mib": 4120}).encode("utf-8")
            with mock.patch.object(
                probe, "_read_regular_0600_bounded", side_effect=[torn, old, stable, stable, stable]
            ):
                res = probe.read_seqlock_advisory(p, max_loads=5)
                self.assertIsNotNone(res)
                self.assertEqual(res["seq"], 4)
            # Exhausted torn reads fail closed
            with mock.patch.object(probe, "_read_regular_0600_bounded", side_effect=[old, stable, old, stable]):
                self.assertIsNone(probe.read_seqlock_advisory(p, max_loads=2))

    def test_classify_mesh_badges_and_quarantines(self) -> None:
        mtp = probe.classify_mesh_endpoint(
            bind_host="127.0.0.1",
            port=18080,
            has_mtls_or_bearer=True,
            explicit_ngl=True,
            native_mtp=True,
            external_drafter=False,
            vram_used_mib=4200,
            tok_per_s=141.0,
        )
        self.assertEqual(probe.BADGE_GREEN_NATIVE_MTP, mtp.badge)

        y75 = probe.classify_mesh_endpoint(
            bind_host="127.0.0.1",
            port=18080,
            has_mtls_or_bearer=True,
            explicit_ngl=True,
            native_mtp=False,
            external_drafter=False,
            vram_used_mib=3900,
            tok_per_s=118.0,
            last_exit_code=75,
        )
        self.assertEqual(probe.BADGE_AMBER_YIELD_75, y75.badge)

        unauth = probe.classify_mesh_endpoint(
            bind_host="127.0.0.1",
            port=18092,
            has_mtls_or_bearer=False,
            explicit_ngl=True,
            native_mtp=False,
            external_drafter=False,
            vram_used_mib=3900,
            tok_per_s=150.0,
        )
        self.assertEqual((probe.BADGE_RED_QUARANTINED, "UNAUTH_SPLICE_DOOR_DETECTED"), (unauth.badge, unauth.reason))

        no_ngl = probe.classify_mesh_endpoint(
            bind_host="127.0.0.1",
            port=18080,
            has_mtls_or_bearer=True,
            explicit_ngl=False,
            native_mtp=False,
            external_drafter=False,
            vram_used_mib=1200,
            tok_per_s=45.0,
        )
        self.assertEqual("CPU_FALLBACK_MISSING_NGL", no_ngl.reason)

        dbl = probe.classify_mesh_endpoint(
            bind_host="127.0.0.1",
            port=18080,
            has_mtls_or_bearer=True,
            explicit_ngl=True,
            native_mtp=True,
            external_drafter=True,
            vram_used_mib=4100,
            tok_per_s=67.5,
        )
        self.assertEqual("DOUBLE_SPECULATION_MTP_CONFLICT", dbl.reason)

    def test_cli_json_status_and_fail_closed_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok_path = _write_0600(
                Path(tmp, "ok.seq"),
                json.dumps(
                    {
                        "seq": 2,
                        "port": 18080,
                        "has_mtls_or_bearer": True,
                        "explicit_ngl": True,
                        "vram_used_mib": 4050,
                        "tok_per_s": 139.2,
                        "native_mtp": True,
                    }
                ),
            )
            self.assertEqual(0, probe.main(["--snapshot", str(ok_path)]))

            # Missing explicit_ngl or has_mtls_or_bearer, or string "false", must fail closed (rc=2)
            for bad_snap in (
                {"seq": 2, "port": 18080, "vram_used_mib": 4050, "tok_per_s": 139.2, "native_mtp": True},
                {"seq": 2, "port": 18092, "explicit_ngl": True, "vram_used_mib": 4050, "tok_per_s": 139.2},
                {
                    "seq": 2,
                    "port": 18092,
                    "has_mtls_or_bearer": "false",
                    "explicit_ngl": True,
                    "vram_used_mib": 4050,
                    "tok_per_s": 139.2,
                },
                {
                    "seq": 2,
                    "port": 18080,
                    "has_mtls_or_bearer": True,
                    "explicit_ngl": "false",
                    "vram_used_mib": 4050,
                    "tok_per_s": 139.2,
                },
            ):
                bad_path = _write_0600(Path(tmp, "bad.seq"), json.dumps(bad_snap))
                self.assertEqual(2, probe.main(["--snapshot", str(bad_path)]))


if __name__ == "__main__":
    unittest.main()
