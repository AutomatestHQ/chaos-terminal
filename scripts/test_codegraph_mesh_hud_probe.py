# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/codegraph_mesh_hud_probe.py (CGR-CT-E1)."""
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

import _seqlock_probe_io as io_mod  # noqa: E402
import codegraph_mesh_hud_probe as probe  # noqa: E402
from test_seqlock_probe_io import fstat_with  # noqa: E402

SCRIPT = _SCRIPTS_DIR / "codegraph_mesh_hud_probe.py"


class TestCodeGraphMeshHudProbe(unittest.TestCase):
    def _write_snap(self, path: Path, payload: dict) -> None:
        path.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(path, 0o600)

    def test_green_graph_synced_and_boundary_below_caps(self) -> None:
        status = probe.classify_hud_status(
            {
                "seq": 4,
                "residual_context_chars": 900,
                "context_budget_tokens": 2000,
                "wal_ratio": 0.05,
                "step_aside": False,
                "borrowed_worktree": False,
            }
        )
        self.assertEqual(status["badge"], probe.BADGE_GREEN)
        self.assertEqual(status["estimated_residual_tokens"], 400)
        self.assertEqual(status["ctx_occupancy_ratio"], 0.2)

        below = probe.classify_hud_status(
            {
                "seq": 4,
                "residual_context_chars": 1572,  # ceil(1572/2.25) = 699 -> 0.699
                "context_budget_tokens": 1000,
                "wal_ratio": 0.2499,
                "wal_bytes": probe.WAL_SOFT_CAP_BYTES - 1,
            }
        )
        self.assertEqual(below["badge"], probe.BADGE_GREEN)

        # Rounding consistency: 0.24999 rounds to 0.25 and triggers AMBER matching emitted field
        rounded_edge = probe.classify_hud_status(
            {"seq": 4, "context_budget_tokens": 1000, "wal_ratio": 0.24999}
        )
        self.assertEqual(rounded_edge["wal_ratio"], 0.25)
        self.assertEqual(rounded_edge["badge"], probe.BADGE_AMBER)

    def test_exact_integer_ceiling_huge_chars_no_overflow(self) -> None:
        huge = 10**40
        status = probe.classify_hud_status(
            {"seq": 2, "residual_context_chars": huge, "context_budget_tokens": huge}
        )
        self.assertEqual(status["estimated_residual_tokens"], (huge * 4 + 8) // 9)

    def test_blue_step_aside_all_leases_and_snapshot_flag(self) -> None:
        for lease in probe.LEASE_FILES:
            with tempfile.TemporaryDirectory() as td:
                cg = Path(td) / ".codegraph"
                cg.mkdir(mode=0o700)
                os.chmod(cg, 0o700)
                (cg / lease).write_text("123", encoding="utf-8")
                dp = probe._probe_codegraph_dir(cg)
                status = probe.classify_hud_status(
                    {"seq": 2, "borrowed_worktree": True, "context_budget_tokens": 1000},
                    dir_probe=dp,
                )
                # Precedence: BLUE > AMBER
                self.assertEqual(status["badge"], probe.BADGE_BLUE)
                self.assertTrue(status["step_aside"])

        snap_step = probe.classify_hud_status(
            {"seq": 2, "step_aside": True, "context_budget_tokens": 1000}
        )
        self.assertEqual(snap_step["badge"], probe.BADGE_BLUE)

        # Precedence: RED > BLUE
        red_over_blue = probe.classify_hud_status(
            {"seq": 2, "step_aside": True, "telemetry_violation": True, "context_budget_tokens": 1000}
        )
        self.assertEqual(red_over_blue["badge"], probe.BADGE_RED)

    def test_amber_borrowed_worktree_high_ctx_wal_caps_and_no_snapshot_downgrade(self) -> None:
        s1 = probe.classify_hud_status({"seq": 2, "borrowed_worktree": True, "context_budget_tokens": 1000})
        self.assertEqual(s1["badge"], probe.BADGE_AMBER)

        s2 = probe.classify_hud_status(
            {"seq": 2, "residual_context_chars": 1800, "context_budget_tokens": 1000}
        )
        self.assertEqual(s2["badge"], probe.BADGE_AMBER)

        s3 = probe.classify_hud_status(
            {"seq": 2, "context_budget_tokens": 1000, "wal_ratio": 0.25}
        )
        self.assertEqual(s3["badge"], probe.BADGE_AMBER)

        s4 = probe.classify_hud_status(
            {"seq": 2, "context_budget_tokens": 1000, "wal_bytes": probe.WAL_SOFT_CAP_BYTES}
        )
        self.assertEqual(s4["badge"], probe.BADGE_AMBER)

        # Tampered/stale snapshot 0.0 must NOT downgrade higher live dir_probe WAL ratio/bytes
        s_live = probe.classify_hud_status(
            {"seq": 2, "context_budget_tokens": 1000, "wal_ratio": 0.0, "wal_bytes": 0},
            dir_probe={"quarantine_reason": None, "step_aside": False, "wal_ratio": 0.42, "wal_bytes": probe.WAL_SOFT_CAP_BYTES},
        )
        self.assertEqual(s_live["badge"], probe.BADGE_AMBER)
        self.assertEqual(s_live["wal_ratio"], 0.42)
        self.assertEqual(s_live["wal_bytes"], probe.WAL_SOFT_CAP_BYTES)

    def test_red_telemetry_invalid_metrics_and_dir_guards(self) -> None:
        s1 = probe.classify_hud_status({"seq": 2, "telemetry_violation": True, "context_budget_tokens": 1000})
        self.assertEqual(s1["badge"], probe.BADGE_RED)

        for bad_snap in (
            {"seq": 2, "residual_context_chars": True, "context_budget_tokens": 1000},
            {"seq": 2, "residual_context_chars": -1, "context_budget_tokens": 1000},
            {"seq": 2, "context_budget_tokens": 0},
            {"seq": 2, "wal_ratio": float("nan"), "context_budget_tokens": 1000},
            {"seq": 2, "wal_ratio": -0.1, "context_budget_tokens": 1000},
            {"seq": 2, "wal_bytes": -1, "context_budget_tokens": 1000},
            {"seq": 2, "borrowed_worktree": "yes", "context_budget_tokens": 1000},
        ):
            res = probe.classify_hud_status(bad_snap)
            self.assertEqual(res["badge"], probe.BADGE_RED)
            self.assertEqual(res["reason"], "INVALID_SNAPSHOT_METRICS")

        # Invalid path hygiene quarantined before lexists()
        for bad_dir in ("", Path("   "), Path("bad\x00path"), Path("bad\x9bdir")):
            dp = probe._probe_codegraph_dir(bad_dir)  # type: ignore[arg-type]
            self.assertEqual(dp["quarantine_reason"], "INVALID_CODEGRAPH_DIR_PATH")

        with tempfile.TemporaryDirectory() as td:
            # Missing leaf beneath clean non-symlink parent -> present False, no quarantine
            dp_missing = probe._probe_codegraph_dir(Path(td) / "nonexistent")
            self.assertFalse(dp_missing["present"])
            self.assertIsNone(dp_missing["quarantine_reason"])

            # Non-dir .codegraph path quarantined
            nondir = Path(td) / "not-a-dir"
            nondir.write_text("x", encoding="utf-8")
            self.assertEqual(
                probe._probe_codegraph_dir(nondir)["quarantine_reason"], "NON_DIR_CODEGRAPH_PATH"
            )

            cg = Path(td) / ".codegraph"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            if os.name == "posix":
                import stat as _stat

                real_fstat = os.fstat

                def _dir_fstat_with(fd: int, m: int) -> os.stat_result:
                    vals = list(real_fstat(fd))
                    vals[_stat.ST_MODE] = _stat.S_IFDIR | m
                    return os.stat_result(vals)

                for mode in (0o770, 0o702, 0o777):
                    with mock.patch.object(
                        os, "fstat", side_effect=lambda fd, m=mode: _dir_fstat_with(fd, m)
                    ):
                        dp = probe._probe_codegraph_dir(cg)
                        self.assertEqual(dp["quarantine_reason"], "GROUP_OR_WORLD_WRITABLE_DIR")

            # Truncated 1..15-byte graph.db MUST fail SQLite magic check
            (cg / "graph.db").write_bytes(b"BAD")
            dp_trunc = probe._probe_codegraph_dir(cg)
            self.assertEqual(dp_trunc["quarantine_reason"], "INVALID_SQLITE_MAGIC")

            # Full invalid magic
            (cg / "graph.db").write_bytes(b"NOT_SQLITE_MAGIC_BYTES")
            self.assertEqual(
                probe._probe_codegraph_dir(cg)["quarantine_reason"], "INVALID_SQLITE_MAGIC"
            )

            # Symlinked graph.db, graph.db-wal, lease, and .codegraph dir/ancestor
            (cg / "graph.db").write_bytes(probe.SQLITE_MAGIC + b"\x00" * 64)
            target = Path(td) / "secret.wal"
            target.write_bytes(b"x" * 128)
            if hasattr(os, "symlink"):
                os.symlink(target, cg / "graph.db-wal")
                (cg / "writer.pid").write_text("99", encoding="utf-8")
                dp_sym = probe._probe_codegraph_dir(cg)
                self.assertEqual(dp_sym["quarantine_reason"], "SYMLINK_OR_SPECIAL_GRAPH.DB-WAL")
                self.assertTrue(dp_sym["step_aside"])
                s_sym = probe.classify_hud_status({"seq": 2, "context_budget_tokens": 1000}, dir_probe=dp_sym)
                self.assertEqual(s_sym["badge"], probe.BADGE_RED)
                self.assertTrue(s_sym["step_aside"])
                (cg / "graph.db-wal").unlink()
                (cg / "writer.pid").unlink()

                os.symlink(target, cg / "rebuild.pid")
                self.assertEqual(
                    probe._probe_codegraph_dir(cg)["quarantine_reason"], "INVALID_LEASE_REBUILD.PID"
                )
                (cg / "rebuild.pid").unlink()

                (cg / "graph.db").unlink()
                os.symlink(target, cg / "graph.db")
                self.assertEqual(
                    probe._probe_codegraph_dir(cg)["quarantine_reason"], "SYMLINK_OR_SPECIAL_GRAPH.DB"
                )
                (cg / "graph.db").unlink()

                link_cg = Path(td) / "link_cg"
                os.symlink(cg, link_cg)
                self.assertEqual(
                    probe._probe_codegraph_dir(link_cg)["quarantine_reason"], "SYMLINK_CODEGRAPH_DIR"
                )
                self.assertEqual(
                    probe._probe_codegraph_dir(link_cg / "missing_child")["quarantine_reason"],
                    "SYMLINK_CODEGRAPH_DIR",
                )

            if hasattr(os, "mkfifo") and os.name == "posix":
                fifo_db = cg / "graph.db"
                os.mkfifo(fifo_db)
                self.assertEqual(
                    probe._probe_codegraph_dir(cg)["quarantine_reason"], "NON_REGULAR_GRAPH.DB"
                )
                fifo_db.unlink()

    def test_fstat_error_does_not_leak_dir_fd(self) -> None:
        if not io_mod._USE_DIRFD_WALK:
            self.skipTest("dir_fd walk unavailable on this platform")
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / ".codegraph"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            opened_fds: list[int] = []
            orig_open_dir = io_mod.open_dir_nofollow

            def _track_open(path: Path | str) -> int:
                fd = orig_open_dir(path)
                opened_fds.append(fd)
                return fd

            with mock.patch.object(io_mod, "open_dir_nofollow", side_effect=_track_open), mock.patch.object(
                os, "fstat", side_effect=OSError("boom")
            ), mock.patch.object(os, "close", wraps=os.close) as close_spy:
                dp = probe._probe_codegraph_dir(cg)
                self.assertEqual(dp["quarantine_reason"], "SYMLINK_OR_UNREADABLE_CODEGRAPH_DIR")
                self.assertEqual(len(opened_fds), 1)
                closed_fds = [c.args[0] for c in close_spy.call_args_list]
                self.assertIn(opened_fds[0], closed_fds)

    def test_live_wal_ratio_invalid_metrics_and_dirfd_lstat_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cg = Path(td) / ".codegraph"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            (cg / "graph.db").write_bytes(probe.SQLITE_MAGIC + b"\x00" * 84)  # 100 B
            (cg / "graph.db-wal").write_bytes(b"w" * 30)  # ratio 0.30
            dp = probe._probe_codegraph_dir(cg)
            self.assertEqual(dp["wal_bytes"], 30)
            self.assertEqual(dp["wal_ratio"], 0.3)

            # Invalid snapshot preserves live dir_probe WAL/step_aside state
            dp_state = {"quarantine_reason": None, "step_aside": True, "wal_ratio": 0.3, "wal_bytes": 30}
            bad = probe.classify_hud_status({"seq": 2, "wal_ratio": -1.0, "context_budget_tokens": 100}, dir_probe=dp_state)
            self.assertEqual(bad["badge"], probe.BADGE_RED)
            self.assertEqual(bad["reason"], "INVALID_SNAPSHOT_METRICS")
            self.assertEqual(bad["wal_bytes"], 30)
            self.assertTrue(bad["step_aside"])

            # Huge >10**308 direct caller does not raise OverflowError (4/9 = 0.4444 -> GREEN)
            huge = 10**310
            s_huge = probe.classify_hud_status({"seq": 2, "residual_context_chars": huge, "context_budget_tokens": huge})
            self.assertEqual(s_huge["badge"], probe.BADGE_GREEN)
            self.assertEqual(s_huge["ctx_occupancy_ratio"], 0.4444)

            # Missing lstat dir_fd support fails closed rather than path-based TOCTOU
            if io_mod._USE_DIRFD_WALK:
                with mock.patch.object(probe, "_SUPPORTS_LSTAT_DIRFD", False):
                    dp_nolstat = probe._probe_codegraph_dir(cg)
                    self.assertEqual(dp_nolstat["quarantine_reason"], "DIRFD_LSTAT_UNAVAILABLE")

            # ENOTDIR ancestor reports NON_DIR_CODEGRAPH_PATH
            file_anc = Path(td) / "file_anc"
            file_anc.write_text("x", encoding="utf-8")
            self.assertEqual(
                probe._probe_codegraph_dir(file_anc / "child")["quarantine_reason"],
                "NON_DIR_CODEGRAPH_PATH",
            )

    def test_odd_and_invalid_seqlock_rejected_within_5_loads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            snap = Path(td) / "snap.json"
            self._write_snap(snap, {"seq": 3, "context_budget_tokens": 1000})
            with mock.patch.object(io_mod, "_read_regular_with_ident", wraps=io_mod._read_regular_with_ident) as spy:
                with self.assertRaisesRegex(io_mod.SeqlockProbeError, "seqlock failed within 5"):
                    probe.read_seqlock_snapshot(snap)
                self.assertLessEqual(spy.call_count, 5)

            for bad_payload in (
                '{"seq": -2}',
                '{"seq": true}',
                '{"seq": 2.5}',
                '{"seq": 2, "seq": 2}',
            ):
                snap.write_text(bad_payload, encoding="utf-8")
                os.chmod(snap, 0o600)
                with self.assertRaises(io_mod.SeqlockProbeError):
                    probe.read_seqlock_snapshot(snap)

            # Hardlinked snapshot refused
            hard = Path(td) / "hard.json"
            self._write_snap(snap, {"seq": 2, "context_budget_tokens": 1000})
            if hasattr(os, "link") and os.name != "nt":
                os.link(snap, hard)
                with self.assertRaisesRegex(io_mod.SeqlockProbeError, "hardlinked"):
                    probe.read_seqlock_snapshot(snap)
                hard.unlink()

    def test_0644_permission_and_symlink_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            snap = Path(td) / "snap.json"
            self._write_snap(snap, {"seq": 2, "context_budget_tokens": 1000})
            if os.name == "posix":
                real_fstat = os.fstat
                with mock.patch.object(
                    os, "fstat", side_effect=lambda fd: fstat_with(real_fstat, fd, mode=0o644)
                ):
                    with self.assertRaisesRegex(io_mod.SeqlockProbeError, "0o600"):
                        probe.read_seqlock_snapshot(snap)
            if hasattr(os, "symlink"):
                lnk = Path(td) / "link.json"
                os.symlink(snap, lnk)
                with self.assertRaisesRegex(io_mod.SeqlockProbeError, "symlink refused"):
                    probe.read_seqlock_snapshot(lnk)

    def test_status_json_and_text_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            snap = Path(td) / "snap.json"
            cg = Path(td) / ".codegraph"
            cg.mkdir(mode=0o700)
            os.chmod(cg, 0o700)
            self._write_snap(
                snap,
                {
                    "seq": 6,
                    "residual_context_chars": 450,
                    "context_budget_tokens": 1000,
                    "wal_ratio": 0.02,
                },
            )
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--snapshot", str(snap), "--codegraph-dir", str(cg), "--status-json"],
                capture_output=True,
                text=True,
                check=True,
            )
            data = json.loads(proc.stdout)
            self.assertEqual(data["badge"], probe.BADGE_GREEN)
            self.assertEqual(data["estimated_residual_tokens"], 200)

            # Plain-text output
            proc_txt = subprocess.run(
                [sys.executable, str(SCRIPT), "--snapshot", str(snap)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertTrue(proc_txt.stdout.startswith(probe.BADGE_GREEN))

            # Dir quarantine short-circuits with rc=2 even if snapshot is missing
            if hasattr(os, "symlink"):
                link_cg = Path(td) / "link_cg"
                os.symlink(cg, link_cg)
                proc_dir = subprocess.run(
                    [sys.executable, str(SCRIPT), "--snapshot", str(Path(td) / "missing.json"), "--codegraph-dir", str(link_cg), "--status-json"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc_dir.returncode, 2)
                self.assertEqual(json.loads(proc_dir.stdout)["reason"], "SYMLINK_CODEGRAPH_DIR")
                link_cg.unlink()

            # Empty --codegraph-dir "" MUST quarantine instead of normalizing to "."
            proc_empty = subprocess.run(
                [sys.executable, str(SCRIPT), "--snapshot", str(snap), "--codegraph-dir", "", "--status-json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_empty.returncode, 2)
            self.assertEqual(json.loads(proc_empty.stdout)["reason"], "INVALID_CODEGRAPH_DIR_PATH")

            # Snapshot telemetry violation -> rc=2
            self._write_snap(snap, {"seq": 6, "telemetry_violation": True, "context_budget_tokens": 1000})
            proc_red = subprocess.run(
                [sys.executable, str(SCRIPT), "--snapshot", str(snap), "--status-json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_red.returncode, 2)
            self.assertEqual(json.loads(proc_red.stdout)["badge"], probe.BADGE_RED)


if __name__ == "__main__":
    unittest.main()
