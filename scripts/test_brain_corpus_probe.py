# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/brain_corpus_probe.py."""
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

_MOD_PATH = Path(__file__).resolve().parent / "brain_corpus_probe.py"
_SPEC = importlib.util.spec_from_file_location("brain_corpus_probe", _MOD_PATH)
assert _SPEC is not None and _SPEC.loader is not None
probe = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = probe
_SPEC.loader.exec_module(probe)


def _snap(**kw: object) -> dict[str, object]:
    d: dict[str, object] = {
        "seq": 4, "pages_saved": 10, "pages_total": 10, "deps_hydrated": 3,
        "deps_total": 3, "first_page_ready": True, "quarantined_items": 0,
        "tdm_reserved_items": 0, "mcp_mode": "readonly_file",
        "spdx_blocked_items": 0, "ssrf_blocked_items": 0,
    }
    d.update(kw)
    return d


class BrainCorpusProbeTest(unittest.TestCase):
    def _w(self, td: str, name: str, data: dict[str, object]) -> Path:
        p = Path(td) / name
        fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(data).encode("utf-8"))
        finally:
            os.close(fd)
        return p

    def test_badges_and_mcp_modes(self) -> None:
        self.assertEqual(probe.classify_hud_status(_snap())["badge"], probe.BADGE_GREEN)
        self.assertEqual(probe.classify_hud_status(_snap(mcp_mode="chrome_socket"))["mcp_mode"], "chrome_socket")
        self.assertEqual(probe.classify_hud_status(_snap(pages_saved=1))["badge"], probe.BADGE_BLUE)
        self.assertEqual(
            probe.classify_hud_status(_snap(first_page_ready=False, pages_saved=0, pages_total=0))["badge"],
            probe.BADGE_IDLE,
        )
        self.assertEqual(probe.classify_hud_status(_snap(quarantined_items=1))["badge"], probe.BADGE_AMBER)
        self.assertEqual(probe.classify_hud_status(_snap(tdm_reserved_items=1))["badge"], probe.BADGE_AMBER)
        self.assertEqual(probe.classify_hud_status(_snap(spdx_blocked_items=1))["badge"], probe.BADGE_RED)
        self.assertEqual(probe.classify_hud_status(_snap(ssrf_blocked_items=1))["badge"], probe.BADGE_RED)
        with self.assertRaises(probe.CorpusProbeError):
            probe.classify_hud_status(_snap(mcp_mode="unauthenticated_tcp"))

    def test_seqlock_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok = self._w(td, "ok.json", _snap())

            # Non-0600 mode rejected on POSIX without creating any world-readable file on disk
            if os.name != "nt":
                real_fstat = os.fstat

                def _fstat_mode_644(fd: int) -> os.stat_result:
                    st = real_fstat(fd)
                    vals = list(st)
                    vals[stat.ST_MODE] = stat.S_IFREG | 0o644
                    return os.stat_result(vals)

                with mock.patch.object(os, "fstat", side_effect=_fstat_mode_644):
                    with self.assertRaises(probe.CorpusProbeError):
                        probe.read_corpus_seqlock(ok)

                if hasattr(os, "getuid"):
                    with mock.patch.object(os, "getuid", return_value=os.getuid() + 1):
                        with self.assertRaises(probe.CorpusProbeError):
                            probe.read_corpus_seqlock(ok)

            # Oversized (> 64 KiB) snapshot rejected
            oversized = self._w(td, "big.json", _snap(extra="a" * (probe.MAX_SNAPSHOT_BYTES + 128)))
            with self.assertRaises(probe.CorpusProbeError):
                probe.read_corpus_seqlock(oversized)

            with self.assertRaises(probe.CorpusProbeError):
                probe.read_corpus_seqlock(self._w(td, "o.json", _snap(seq=5)), max_attempts=2)

            # Direct symlink and symlinked parent directory both rejected
            link = Path(td) / "l.json"
            try:
                os.symlink(ok, link)
            except OSError:
                if os.name != "nt":
                    raise
            else:
                with self.assertRaises(probe.CorpusProbeError):
                    probe.read_corpus_seqlock(link)
                real_sub = Path(td) / "real_sub"
                real_sub.mkdir()
                self._w(str(real_sub), "ok.json", _snap())
                link_sub = Path(td) / "link_sub"
                os.symlink(real_sub, link_sub, target_is_directory=True)
                with self.assertRaises(probe.CorpusProbeError):
                    probe.read_corpus_seqlock(link_sub / "ok.json")

            a, b = json.dumps(_snap(seq=2)).encode(), json.dumps(_snap(seq=4)).encode()
            with mock.patch.object(probe, "_read_regular_0600", side_effect=[a, b, b, b]):
                self.assertEqual(probe.read_corpus_seqlock(ok)["seq"], 4)

            # max_attempts clamped to <= 5
            odd = json.dumps(_snap(seq=5)).encode()
            with mock.patch.object(probe, "_read_regular_0600", return_value=odd) as mocked_read:
                with self.assertRaises(probe.CorpusProbeError):
                    probe.read_corpus_seqlock(ok, max_attempts=99)
                self.assertEqual(mocked_read.call_count, probe.MAX_SEQLOCK_ATTEMPTS)

            bad = self._w(td, "bad.json", _snap(ssrf_blocked_items=1))
            self.assertEqual(probe.main(["--snapshot", str(ok)]), 0)
            self.assertEqual(probe.main(["--snapshot", str(bad)]), 2)


if __name__ == "__main__":
    unittest.main()
