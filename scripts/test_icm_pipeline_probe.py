#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for ChaosTerminal ICM pipeline probe (#ICM-CT-E1)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))
import _seqlock_probe_io as io_mod
import icm_pipeline_probe as probe
from test_seqlock_probe_io import fstat_with, write_0600


def _make_stage(
    root: Path,
    name: str,
    context: str | None = "# Stage\nGoal.\n",
    outputs: list[str] | None = None,
    check: str | None = None,
) -> Path:
    sdir = root / "stages" / name
    sdir.mkdir(parents=True, exist_ok=True)
    if context is not None:
        (sdir / "CONTEXT.md").write_text(context, encoding="utf-8")
    out_dir = sdir / "output"
    out_dir.mkdir(exist_ok=True)
    for fname in outputs or []:
        (out_dir / fname).write_text("artifact\n", encoding="utf-8")
    if check is not None:
        (sdir / "check.md").write_text(check, encoding="utf-8")
    return sdir


class TestIcmPipelineProbe(unittest.TestCase):
    def test_green_blue_amber_and_red_badges(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            _make_stage(ws, "01_research", outputs=["brief.md"], check="\ufeffpass\r\nAll verified.\r\n")
            _make_stage(ws, "02_draft", outputs=["script.md"], check="pass\n")
            st = probe.probe_workspace(ws)
            self.assertEqual(st.badge, probe.BADGE_GREEN)
            self.assertEqual(st.passed_stages, 2)
            self.assertTrue(st.token_budget_ok)

        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            _make_stage(ws, "01_research", outputs=["brief.md"], check="pass\n")
            _make_stage(ws, "02_draft", outputs=[])
            st = probe.probe_workspace(ws)
            self.assertEqual(st.badge, probe.BADGE_BLUE)
            self.assertEqual(st.pending_stages, 1)

        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            _make_stage(ws, "01_research", outputs=["brief.md"], check="pass\n")
            _make_stage(ws, "02_review", context="Requires human_edit_gate before publish.\n", outputs=["draft.md"])
            st = probe.probe_workspace(ws)
            self.assertEqual(st.badge, probe.BADGE_AMBER)
            self.assertEqual(st.human_gate_stages, 1)

        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            _make_stage(ws, "01_review", context="Requires human_edit_gate before publish.\n", outputs=["draft.md"], check="   \n")
            st = probe.probe_workspace(ws)
            self.assertEqual(st.badge, probe.BADGE_AMBER)
            self.assertEqual(st.human_gate_stages, 1)

        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            _make_stage(ws, "01_research", outputs=["brief.md"], check="fail: missing primary source\n")
            st = probe.probe_workspace(ws)
            self.assertEqual(st.badge, probe.BADGE_RED)
            self.assertEqual(st.failed_stages, 1)
            self.assertIn("missing primary source", st.reason)

    def test_verdict_parsing_missing_context_and_token_budget(self) -> None:
        self.assertEqual(probe.parse_check_verdict("passfoo")[0], "fail")
        self.assertEqual(probe.parse_check_verdict("pass-failed")[0], "fail")
        self.assertEqual(probe.parse_check_verdict("pass; fail: bad")[0], "fail")
        self.assertEqual(probe.parse_check_verdict("pass fail: bad")[0], "fail")
        self.assertEqual(probe.parse_check_verdict("\x85pass")[0], "fail")
        self.assertEqual(probe.parse_check_verdict("pass\u2028fail: bad")[0], "fail")
        self.assertEqual(probe.parse_check_verdict("fail:   "), ("fail", "unspecified failure"))
        self.assertEqual(probe.parse_check_verdict("\ufeffpass\r\n")[0], "pass")

        # Missing CONTEXT.md MUST fail even if check.md says pass
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            _make_stage(ws, "01_nocontext", context=None, outputs=["a.md"], check="pass\n")
            st = probe.probe_workspace(ws)
            self.assertEqual(st.badge, probe.BADGE_RED)
            self.assertIn("missing CONTEXT.md", st.reason)

        # UTF-8 byte-based token budget check (multi-byte Arabic chars count as bytes, not chars)
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            huge_ar = "م" * (probe.MAX_STEP_TOKENS * 2 + 20)
            _make_stage(ws, "01_bloated", context=huge_ar, outputs=["a.md"], check="pass\n")
            st = probe.probe_workspace(ws)
            self.assertEqual(st.badge, probe.BADGE_RED)
            self.assertFalse(st.token_budget_ok)

    def test_symlink_broken_symlink_and_non_regular_output_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            target = ws / "outside.md"
            target.write_text("pass\n", encoding="utf-8")
            sdir = _make_stage(ws, "01_sym", outputs=["a.md"])
            chk = sdir / "check.md"
            try:
                chk.symlink_to(target)
            except OSError:
                if os.name != "nt":
                    raise
                return
            with self.assertRaises(probe.IcmProbeError):
                probe.probe_workspace(ws)
            chk.unlink()
            chk.symlink_to(ws / "does_not_exist.md")
            with self.assertRaises(probe.IcmProbeError):
                probe.probe_workspace(ws)
            chk.unlink()

            sym_stage = ws / "stages" / "02_evil"
            sym_stage.symlink_to(sdir, target_is_directory=True)
            with self.assertRaises(probe.IcmProbeError):
                probe.probe_workspace(ws)
            sym_stage.unlink()

            sym_out = sdir / "output" / "leak.md"
            sym_out.symlink_to(target)
            with self.assertRaises(probe.IcmProbeError):
                probe.probe_workspace(ws)
            sym_out.unlink()

            if hasattr(os, "mkfifo") and os.name != "nt":
                fifo = sdir / "output" / "pipe"
                os.mkfifo(fifo, 0o600)
                with self.assertRaises(probe.IcmProbeError):
                    probe.probe_workspace(ws)
                fifo.unlink()

    def test_seqlock_snapshot_strict_types_gate_precedence_and_load_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            payload = {
                "seq": 4,
                "human_gate_pending": False,
                "stages": [
                    {"stage_id": "01_ingest", "context_tokens_est": 600, "verdict": "pass", "output_count": 2},
                ],
            }
            snap = write_0600(Path(td) / "icm_state.json", json.dumps(payload))
            st = probe.probe_seqlock_snapshot(snap)
            self.assertEqual(st.badge, probe.BADGE_GREEN)
            self.assertEqual(st.seq, 4)

            # human_gate_pending=True overrides empty stages list
            write_0600(snap, json.dumps({"seq": 4, "human_gate_pending": True, "stages": []}))
            self.assertEqual(probe.probe_seqlock_snapshot(snap).badge, probe.BADGE_AMBER)

            # has_context=False cannot pass via snapshot
            write_0600(snap, json.dumps({"seq": 4, "stages": [{"stage_id": "01_a", "has_context": False, "verdict": "pass"}]}))
            self.assertEqual(probe.probe_seqlock_snapshot(snap).badge, probe.BADGE_RED)

            for bad in (
                {"seq": 2, "human_gate_pending": "false", "stages": []},
                {"seq": True, "stages": []},
                {"seq": 2.0, "stages": []},
                {"seq": 2, "stages": [{"stage_id": "01_a\n", "verdict": "pass"}]},
                {"seq": 2, "stages": [{"stage_id": "01_a", "context_tokens_est": True, "verdict": "pass"}]},
                {"seq": 2, "stages": [{"stage_id": "01_a", "has_context": "false", "verdict": "pass"}]},
                {"seq": 2, "stages": [{"stage_id": "01_a", "detail": "ok\u202e", "verdict": "pass"}]},
                {"seq": 2, "stages": [{"stage_id": "01_a", "verdict": "pass"}, {"stage_id": "01_a", "verdict": "pass"}]},
            ):
                write_0600(snap, json.dumps(bad))
                with self.assertRaises(probe.IcmProbeError):
                    probe.probe_seqlock_snapshot(snap)

            write_0600(snap, json.dumps(payload))
            if os.name != "nt":
                real_fstat = os.fstat
                for bad_mode in (0o644, 0o640, 0o700):
                    with mock.patch.object(os, "fstat", side_effect=lambda fd, m=bad_mode: fstat_with(real_fstat, fd, mode=m)):
                        with self.assertRaises(probe.IcmProbeError):
                            probe.probe_seqlock_snapshot(snap)
                with mock.patch.object(os, "fstat", side_effect=lambda fd: fstat_with(real_fstat, fd, nlink=2)):
                    with self.assertRaises(probe.IcmProbeError):
                        probe.probe_seqlock_snapshot(snap)
                if hasattr(os, "geteuid"):
                    with mock.patch.object(os, "geteuid", return_value=os.geteuid() + 1):
                        with self.assertRaises(probe.IcmProbeError):
                            probe.probe_seqlock_snapshot(snap)

            # Odd seq fails closed in exactly 5 total loads; transition converges in 3
            write_0600(snap, json.dumps({"seq": 3, "stages": []}))
            with mock.patch.object(io_mod, "_read_regular_with_ident", wraps=io_mod._read_regular_with_ident) as spy:
                with self.assertRaises(probe.IcmProbeError):
                    probe.probe_seqlock_snapshot(snap)
                self.assertEqual(spy.call_count, probe.MAX_SEQLOCK_LOADS)

            seq2 = json.dumps({"seq": 2, "stages": []}).encode("utf-8")
            seq4 = json.dumps({"seq": 4, "stages": []}).encode("utf-8")
            with mock.patch.object(
                io_mod, "_read_regular_with_ident", side_effect=[(seq2, (1, 1)), (seq4, (1, 2)), (seq4, (1, 2))]
            ) as spy2:
                self.assertEqual(probe.probe_seqlock_snapshot(snap).seq, 4)
                self.assertEqual(spy2.call_count, 3)

    def test_cli_workspace_snapshot_and_error_exit(self) -> None:
        script = _SCRIPTS_DIR / "icm_pipeline_probe.py"
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            _make_stage(ws, "01_one", outputs=["ok.txt"], check="pass\n")
            r = subprocess.run([sys.executable, str(script), "--workspace", str(ws), "--status-json"], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["badge"], probe.BADGE_GREEN)

            snap = write_0600(ws / "s.json", json.dumps({"seq": 2, "stages": [{"stage_id": "01_one", "verdict": "pass"}]}))
            r2 = subprocess.run([sys.executable, str(script), "--snapshot", str(snap), "--status-json"], capture_output=True, text=True, timeout=30)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(json.loads(r2.stdout)["badge"], probe.BADGE_GREEN)

            write_0600(snap, '{"seq": 2, "x": ' + ("9" * 4500) + ', "stages": []}')
            r3 = subprocess.run([sys.executable, str(script), "--snapshot", str(snap), "--status-json"], capture_output=True, text=True, timeout=30)
            self.assertEqual(r3.returncode, 1)
            self.assertEqual(json.loads(r3.stdout)["badge"], probe.BADGE_RED)


if __name__ == "__main__":
    unittest.main()
