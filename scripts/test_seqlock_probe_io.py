# SPDX-License-Identifier: Apache-2.0
"""Direct unit tests for shared scripts/_seqlock_probe_io.py security guards."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))
import _seqlock_probe_io as io_mod


def write_0600(path: Path, payload: str) -> Path:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload.encode("utf-8"))
    finally:
        os.close(fd)
    return path


def fstat_with(real_fstat, fd: int, *, mode: int = 0o600, nlink: int = 1) -> os.stat_result:
    s = real_fstat(fd)
    vals = list(s)
    vals[stat.ST_MODE] = stat.S_IFREG | mode
    vals[stat.ST_NLINK] = nlink
    return os.stat_result(vals)


class SeqlockProbeIoTest(unittest.TestCase):
    def test_duplicate_keys_nonfinite_and_oversize_digits_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "s.json"
            for bad in (
                '{"seq": 2, "seq": 3}',
                '{"seq": 2, "flag": false, "flag": true}',
                '{"seq": 2, "x": NaN}',
                '{"seq": 2, "x": Infinity}',
                '{"seq": 2, "x": 1e309}',
                '{"seq": 2, "x": ' + ("9" * 65) + '}',
                '{"seq": 2, "x": ' + ("9" * 4500) + '}',
                '{"a": ' * 1500 + '1' + '}' * 1500,
            ):
                write_0600(p, bad)
                with self.assertRaises(io_mod.SeqlockProbeError):
                    io_mod.read_seqlock_snapshot(p)

            if hasattr(sys, "set_int_max_str_digits"):
                old_limit = sys.get_int_max_str_digits()
                try:
                    sys.set_int_max_str_digits(0)
                    write_0600(p, '{"seq": 2, "x": ' + ("9" * 4500) + '}')
                    with self.assertRaises(io_mod.SeqlockProbeError):
                        io_mod.read_seqlock_snapshot(p)
                finally:
                    sys.set_int_max_str_digits(old_limit)

    def test_inode_swap_and_max_loads_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = write_0600(Path(td) / "s.json", json.dumps({"seq": 4}))
            with self.assertRaises(io_mod.SeqlockProbeError):
                io_mod.read_seqlock_snapshot(p, max_loads=1)
            with self.assertRaises(io_mod.SeqlockProbeError):
                io_mod.read_seqlock_snapshot(p, max_loads=0)
            with self.assertRaises(io_mod.SeqlockProbeError):
                io_mod.read_seqlock_snapshot(p, max_loads=2.5)  # type: ignore[arg-type]
            with self.assertRaises(io_mod.SeqlockProbeError):
                io_mod.read_regular_bounded(b"/tmp/bytes")  # type: ignore[arg-type]
            if io_mod._USE_DIRFD_WALK:
                with self.assertRaises(io_mod.SeqlockProbeError):
                    io_mod.open_dir_nofollow(Path(td) / "sub" / "..")
                double_slash_path = Path("//" + str(p).lstrip("/"))
                self.assertEqual(io_mod.read_regular_bounded(double_slash_path), json.dumps({"seq": 4}).encode("utf-8"))
                with self.assertRaises(io_mod.SeqlockProbeError):
                    io_mod.read_regular_bounded(Path("//"))

            raw = b'{"seq": 4}'
            # Same bytes across swapped inode (ABA) must NOT confirm until same inode repeats
            with mock.patch.object(
                io_mod,
                "_read_regular_with_ident",
                side_effect=[(raw, (1, 100)), (raw, (1, 200)), (raw, (1, 200))],
            ) as spy:
                self.assertEqual(io_mod.read_seqlock_snapshot(p)["seq"], 4)
                self.assertEqual(spy.call_count, 3)

            with mock.patch.object(
                io_mod,
                "_read_regular_with_ident",
                side_effect=[(raw, (1, k)) for k in range(10)],
            ) as spy2:
                with self.assertRaises(io_mod.SeqlockProbeError):
                    io_mod.read_seqlock_snapshot(p, max_loads=99)
                self.assertEqual(spy2.call_count, 5)

    def test_non_regular_fifo_short_reads_growth_and_control_chars(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Directory rejected
            with self.assertRaises(io_mod.SeqlockProbeError):
                io_mod.read_regular_bounded(Path(td))
            # Embedded NUL rejected
            with self.assertRaises(io_mod.SeqlockProbeError):
                io_mod.read_regular_bounded(Path(td) / "bad\x00name")
            # POSIX FIFO rejected non-blockingly
            if hasattr(os, "mkfifo") and os.name != "nt":
                fifo = Path(td) / "pipe.fifo"
                os.mkfifo(fifo, 0o600)
                with self.assertRaises(io_mod.SeqlockProbeError):
                    io_mod.read_regular_bounded(fifo, require_mode_0600=True)
            # Short-read loop reassembles full payload
            p = write_0600(Path(td) / "s.json", '{"seq": 2}')
            chunks = [b'{"se', b'q": 2}', b""]
            with mock.patch.object(os, "read", side_effect=chunks):
                self.assertEqual(io_mod.read_regular_bounded(p), b'{"seq": 2}')
            # Growth past cap mid-read rejected
            with mock.patch.object(os, "read", side_effect=[b"a" * 10, b"b" * 10]):
                with self.assertRaises(io_mod.SeqlockProbeError):
                    io_mod.read_regular_bounded(p, max_bytes=12)

        self.assertTrue(io_mod.has_control_chars("vulkan\x9b31m"))
        self.assertTrue(io_mod.has_control_chars("vulkan\u202eabc"))
        self.assertTrue(io_mod.has_control_chars("a\u2028b"))
        self.assertFalse(io_mod.has_control_chars("vulkan-q4_k_m"))
        self.assertIsNone(io_mod.strict_float({"x": int("9" * 400)}, "x"))

    def test_double_slash_and_trailing_slash_edge_cases(self) -> None:
        if os.name == "nt":
            return
        with tempfile.TemporaryDirectory() as td:
            sub = Path(td) / "sub"
            sub.mkdir(mode=0o700)
            p = write_0600(sub / "file.json", '{"seq": 6}')
            raw_parts = str(p).lstrip("/").split("/")
            double_internal = "//" + "//".join(raw_parts)
            single_lead_double_internal = "/" + "//".join(raw_parts)
            expected_bytes = b'{"seq": 6}'

            for use_dirfd in (True, False):
                if use_dirfd and not io_mod._USE_DIRFD_WALK:
                    continue
                with mock.patch.object(io_mod, "_USE_DIRFD_WALK", use_dirfd):
                    self.assertEqual(io_mod.read_regular_bounded(Path(double_internal)), expected_bytes)
                    self.assertEqual(io_mod.read_regular_bounded(Path(single_lead_double_internal)), expected_bytes)
                    self.assertEqual(io_mod.read_seqlock_snapshot(double_internal)["seq"], 6)

                    # Raw "//" and "///" and trailing-slash file paths must be rejected deterministically
                    for bad in (Path("//"), "//", "///", "////", str(p) + "/", "//" + str(p).lstrip("/") + "/"):
                        with self.assertRaises(io_mod.SeqlockProbeError, msg=f"use_dirfd={use_dirfd} bad={bad!r}"):
                            io_mod.read_regular_bounded(bad)  # type: ignore[arg-type]
                        with self.assertRaises(io_mod.SeqlockProbeError, msg=f"seqlock use_dirfd={use_dirfd} bad={bad!r}"):
                            io_mod.read_seqlock_snapshot(bad)

                    # Relative path with ".." must be rejected on both dir_fd and fallback paths
                    rel_dotdot = os.path.join("a", "..", "b")
                    with self.assertRaises(io_mod.SeqlockProbeError, msg=f"use_dirfd={use_dirfd} rel_dotdot"):
                        io_mod.read_regular_bounded(Path(rel_dotdot))

                    # "//a" normalizes cleanly to "/a" (not rejected as multi-slash root)
                    self.assertEqual(io_mod._to_abs_path(Path("//a")), Path("/a"))
                    # "/a//b" normalizes cleanly to "/a/b"
                    self.assertEqual(io_mod._to_abs_path("/a//b"), Path("/a/b"))
                    # has_symlink_ancestor handles leading "//" consistently
                    self.assertEqual(
                        io_mod.has_symlink_ancestor(Path(double_internal)),
                        io_mod.has_symlink_ancestor(p),
                    )
                    # Trailing slash directory path works for open_dir_nofollow, rejected for "//"/"///"
                    if use_dirfd:
                        for bad_dir in (Path("//"), "//", "///"):
                            with self.assertRaises(io_mod.SeqlockProbeError):
                                io_mod.open_dir_nofollow(bad_dir)
                        dfd = io_mod.open_dir_nofollow("//" + str(sub).lstrip("/"))
                        os.close(dfd)

    def test_dot_and_dotdot_leaf_paths_rejected_without_opening_root(self) -> None:
        if os.name == "nt":
            return
        for use_dirfd in (True, False):
            if use_dirfd and not io_mod._USE_DIRFD_WALK:
                continue
            with mock.patch.object(io_mod, "_USE_DIRFD_WALK", use_dirfd):
                for bad in ("/tmp/foo/.", "/tmp/foo/..", ".", "..", "/tmp/foo/./", "/tmp/foo/../"):
                    with mock.patch.object(os, "open") as open_spy:
                        with self.assertRaises(
                            io_mod.SeqlockProbeError, msg=f"read use_dirfd={use_dirfd} bad={bad!r}"
                        ):
                            io_mod.read_regular_bounded(bad)  # type: ignore[arg-type]
                        with self.assertRaises(
                            io_mod.SeqlockProbeError, msg=f"seqlock use_dirfd={use_dirfd} bad={bad!r}"
                        ):
                            io_mod.read_seqlock_snapshot(bad)
                        with self.assertRaises(
                            io_mod.SeqlockProbeError, msg=f"open_dir use_dirfd={use_dirfd} bad={bad!r}"
                        ):
                            io_mod.open_dir_nofollow(bad)
                        open_spy.assert_not_called()


if __name__ == "__main__":
    unittest.main()
