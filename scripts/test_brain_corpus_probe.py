# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/brain_corpus_probe.py."""
from __future__ import annotations

import json, os, tempfile, unittest
from pathlib import Path
from unittest import mock

import scripts.brain_corpus_probe as probe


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
    def _w(self, td: str, name: str, data: dict[str, object], mode: int = 0o600) -> Path:
        p = Path(td) / name
        p.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(p, mode)
        return p

    def test_badges_and_mcp_modes(self) -> None:
        self.assertEqual(probe.classify_hud_status(_snap())["badge"], probe.BADGE_GREEN)
        self.assertEqual(probe.classify_hud_status(_snap(mcp_mode="chrome_socket"))["mcp_mode"], "chrome_socket")
        self.assertEqual(probe.classify_hud_status(_snap(pages_saved=1))["badge"], probe.BADGE_BLUE)
        self.assertEqual(probe.classify_hud_status(_snap(quarantined_items=1))["badge"], probe.BADGE_AMBER)
        self.assertEqual(probe.classify_hud_status(_snap(tdm_reserved_items=1))["badge"], probe.BADGE_AMBER)
        self.assertEqual(probe.classify_hud_status(_snap(spdx_blocked_items=1))["badge"], probe.BADGE_RED)
        self.assertEqual(probe.classify_hud_status(_snap(ssrf_blocked_items=1))["badge"], probe.BADGE_RED)
        with self.assertRaises(probe.CorpusProbeError):
            probe.classify_hud_status(_snap(mcp_mode="unauthenticated_tcp"))

    def test_seqlock_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(probe.CorpusProbeError):
                probe.read_corpus_seqlock(self._w(td, "m.json", _snap(), 0o644))
            with self.assertRaises(probe.CorpusProbeError):
                probe.read_corpus_seqlock(self._w(td, "o.json", _snap(seq=5)), max_attempts=2)
            ok = self._w(td, "ok.json", _snap())
            link = Path(td) / "l.json"
            os.symlink(ok, link)
            with self.assertRaises(probe.CorpusProbeError):
                probe.read_corpus_seqlock(link)
            a, b = json.dumps(_snap(seq=2)).encode(), json.dumps(_snap(seq=4)).encode()
            with mock.patch.object(probe, "_read_regular_0600", side_effect=[a, b, b, b]):
                self.assertEqual(probe.read_corpus_seqlock(ok)["seq"], 4)
            bad = self._w(td, "bad.json", _snap(ssrf_blocked_items=1))
            self.assertEqual(probe.main(["--snapshot", str(ok)]), 0)
            self.assertEqual(probe.main(["--snapshot", str(bad)]), 2)


if __name__ == "__main__":
    unittest.main()
