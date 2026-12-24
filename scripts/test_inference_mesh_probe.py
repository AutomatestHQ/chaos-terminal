"""Unit tests for scripts/inference_mesh_probe.py (#NSP-CT-E1)."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

_MOD_PATH = Path(__file__).resolve().parent / "inference_mesh_probe.py"
_SPEC = importlib.util.spec_from_file_location("inference_mesh_probe", _MOD_PATH)
assert _SPEC is not None and _SPEC.loader is not None
probe = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = probe
_SPEC.loader.exec_module(probe)


class InferenceMeshProbeTest(unittest.TestCase):
    def test_seqlock_advisory_enforces_0600_and_even_seq(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "mesh.seq")
            p.write_text(json.dumps({"seq": 4, "vram_used_mib": 4120, "tok_per_s": 138.4}), encoding="utf-8")
            os.chmod(p, 0o644)
            self.assertIsNone(probe.read_seqlock_advisory(p))
            os.chmod(p, 0o600)
            self.assertEqual(4120, probe.read_seqlock_advisory(p)["vram_used_mib"])
            p.write_text(json.dumps({"seq": 5, "vram_used_mib": 4120}), encoding="utf-8")
            os.chmod(p, 0o600)
            self.assertIsNone(probe.read_seqlock_advisory(p))
            link = Path(tmp, "mesh.link")
            link.symlink_to(p)
            self.assertIsNone(probe.read_seqlock_advisory(link))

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

    def test_cli_json_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "ok.seq")
            p.write_text(
                json.dumps({"seq": 2, "port": 18080, "vram_used_mib": 4050, "tok_per_s": 139.2, "native_mtp": True}),
                encoding="utf-8",
            )
            os.chmod(p, 0o600)
            self.assertEqual(0, probe.main(["--snapshot", str(p)]))


if __name__ == "__main__":
    unittest.main()
