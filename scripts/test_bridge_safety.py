#!/usr/bin/env python3
"""Unit and integration regression tests for POSIX & tmux bridge safety (#93)."""

import ast
import errno
import importlib.util
import os
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGES_DIR = REPO_ROOT / "chaos-server" / "src" / "main" / "resources" / "bridges"
POSIX_ATTACH_PATH = BRIDGES_DIR / "posix_desktop_attach.py"
TMUX_BRIDGE_PATH = BRIDGES_DIR / "tmux_raw_bridge.py"
POSIX_PTY_BRIDGE_PATH = BRIDGES_DIR / "posix_pty_bridge.py"


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_ast(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _extract_top_level_func(tree, func_name):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == func_name:
            return node
    raise AssertionError(f"Function {func_name!r} not found in AST")


def _extract_top_level_assign(tree, target_name):
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == target_name:
                    return node
    raise AssertionError(f"Assignment {target_name!r} not found in AST")


def _compile_func(path, func_name, namespace):
    tree = _parse_ast(path)
    fn_node = _extract_top_level_func(tree, func_name)
    mod = ast.Module(body=[fn_node], type_ignores=[])
    ast.fix_missing_locations(mod)
    exec(compile(mod, str(path), "exec"), namespace)
    return namespace[func_name]


def _called_names(func_node):
    names = set()
    for node in ast.walk(func_node):
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                names.add(fn.id)
            elif isinstance(fn, ast.Attribute):
                names.add(fn.attr)
                if isinstance(fn.value, ast.Name):
                    names.add(f"{fn.value.id}.{fn.attr}")
    return names


@unittest.skipIf(os.name == "nt", "POSIX-only attach bridge (imports fcntl/termios/tty)")
class PosixDesktopAttachSafetyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module("posix_desktop_attach_mod", POSIX_ATTACH_PATH)

    def test_valid_0600_and_0400_token_consumed_once(self):
        with tempfile.TemporaryDirectory() as td:
            for mode in (0o600, 0o400):
                p = Path(td) / f"tok_{mode:o}.tok"
                tok = "a" * 64
                p.write_text(tok + "\n", encoding="ascii")
                os.chmod(p, mode)
                self.assertEqual(self.mod.read_and_consume_token_file(str(p)), tok)
                self.assertFalse(p.exists())

    def test_rejects_symlink_without_unlinking_link_or_target(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "target.tok"
            target.write_text("b" * 64, encoding="ascii")
            os.chmod(target, 0o600)
            link = Path(td) / "link.tok"
            os.symlink(target, link)

            self.assertIsNone(self.mod.read_and_consume_token_file(str(link)))
            self.assertTrue(link.is_symlink(), "Rejected symlink must NOT be unlinked")
            self.assertTrue(target.exists(), "Target of rejected symlink must NOT be unlinked")

    def test_rejects_permissive_modes_without_unlinking(self):
        with tempfile.TemporaryDirectory() as td:
            for mode in (0o644, 0o640, 0o660, 0o604, 0o700):
                p = Path(td) / f"bad_{mode:o}.tok"
                p.write_text("c" * 64, encoding="ascii")
                os.chmod(p, mode)
                self.assertIsNone(self.mod.read_and_consume_token_file(str(p)), f"mode {mode:o} must fail")
                self.assertTrue(p.exists(), f"Rejected mode {mode:o} file must NOT be unlinked")

    def test_rejects_wrong_owner_without_unlinking(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "foreign.tok"
            p.write_text("d" * 64, encoding="ascii")
            os.chmod(p, 0o600)
            real_fstat = os.fstat

            def fake_fstat(fd):
                st = real_fstat(fd)
                return types.SimpleNamespace(
                    st_mode=st.st_mode,
                    st_nlink=st.st_nlink,
                    st_uid=os.geteuid() + 1,
                    st_size=st.st_size,
                    st_dev=st.st_dev,
                    st_ino=st.st_ino,
                )

            with mock.patch.object(os, "fstat", side_effect=fake_fstat):
                self.assertIsNone(self.mod.read_and_consume_token_file(str(p)))
            self.assertTrue(p.exists(), "Foreign-owned token file must NOT be unlinked")

    def test_rejects_fifo_and_oversized_file_without_unlinking(self):
        with tempfile.TemporaryDirectory() as td:
            fifo = Path(td) / "bad.fifo"
            os.mkfifo(fifo, 0o600)
            self.assertIsNone(self.mod.read_and_consume_token_file(str(fifo)))
            self.assertTrue(fifo.exists(), "Rejected FIFO must NOT be unlinked")

            big = Path(td) / "big.tok"
            big.write_bytes(b"e" * (self.mod.MAX_TOKEN_FILE_BYTES + 10))
            os.chmod(big, 0o600)
            self.assertIsNone(self.mod.read_and_consume_token_file(str(big)))
            self.assertTrue(big.exists(), "Oversized token file must NOT be unlinked")

    def test_rejects_hardlink_and_invalid_port(self):
        with tempfile.TemporaryDirectory() as td:
            orig = Path(td) / "orig.tok"
            orig.write_text("h" * 64, encoding="ascii")
            os.chmod(orig, 0o600)
            hard = Path(td) / "hard.tok"
            os.link(orig, hard)
            self.assertIsNone(self.mod.read_and_consume_token_file(str(hard)))
            self.assertTrue(orig.exists())
            self.assertTrue(hard.exists())

        for bad_port in ("abc", "0", "65536", "-1"):
            with mock.patch.object(sys, "argv", ["posix_desktop_attach.py", bad_port]):
                self.assertEqual(self.mod.main(), 2, f"port={bad_port}")

    def test_rejects_unsafe_parent_and_ancestor_dirs_without_unlinking(self):
        with tempfile.TemporaryDirectory() as td:
            real_parent = Path(td) / "real_parent"
            real_parent.mkdir(mode=0o700)
            tok = real_parent / "t.tok"
            tok.write_text("p" * 64, encoding="ascii")
            os.chmod(tok, 0o600)

            sym_parent = Path(td) / "sym_parent"
            os.symlink(real_parent, sym_parent)
            self.assertIsNone(self.mod.read_and_consume_token_file(str(sym_parent / "t.tok")))
            self.assertTrue(tok.exists())

            sub = real_parent / "sub"
            sub.mkdir(mode=0o700)
            sub_tok = sub / "s.tok"
            sub_tok.write_text("q" * 64, encoding="ascii")
            os.chmod(sub_tok, 0o600)
            self.assertIsNone(self.mod.read_and_consume_token_file(str(sym_parent / "sub" / "s.tok")))
            self.assertTrue(sub_tok.exists())

            real_lstat = os.lstat
            euid = os.geteuid()
            for bad_uid, bad_mode in ((euid + 1, 0o700), (euid, 0o770), (0, 0o777)):
                def bad_parent_lstat(path, _uid=bad_uid, _mode=bad_mode):
                    st = real_lstat(path)
                    if os.path.abspath(path) == os.path.abspath(str(real_parent)):
                        return types.SimpleNamespace(st_mode=stat.S_IFDIR | _mode, st_uid=_uid)
                    return st

                with mock.patch.object(os, "lstat", side_effect=bad_parent_lstat):
                    self.assertIsNone(self.mod.read_and_consume_token_file(str(tok)))
                self.assertTrue(tok.exists())

    def test_macos_root_symlink_ancestors_allow_only_root_expected_targets(self):
        with mock.patch.object(sys, "platform", "darwin"):
            def fake_lstat_ok(path):
                if path in ("/tmp", "/var"):
                    return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o700, st_uid=0)
                if path == "/private/tmp":
                    return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=0)
                return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)

            def fake_realpath_ok(path):
                return "/private/tmp" if path == "/tmp" else path

            with mock.patch.object(os, "lstat", side_effect=fake_lstat_ok), \
                mock.patch.object(os.path, "realpath", side_effect=fake_realpath_ok):
                self.assertTrue(self.mod._is_safe_parent_dir("/tmp/chaosterm-dir"))

            def fake_lstat_nonroot(path):
                if path == "/tmp":
                    return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o700, st_uid=os.geteuid() + 1)
                return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)

            with mock.patch.object(os, "lstat", side_effect=fake_lstat_nonroot), \
                mock.patch.object(os.path, "realpath", side_effect=fake_realpath_ok):
                self.assertFalse(self.mod._is_safe_parent_dir("/tmp/chaosterm-dir"))

            with mock.patch.object(os, "lstat", side_effect=fake_lstat_ok), \
                mock.patch.object(os.path, "realpath", return_value="/other/tmp"):
                self.assertFalse(self.mod._is_safe_parent_dir("/tmp/chaosterm-dir"))

    def test_skips_unlink_if_inode_replaced_after_read(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "race.tok"
            p.write_text("f" * 64, encoding="ascii")
            os.chmod(p, 0o600)
            real_lstat = os.lstat

            def swapped_lstat(path):
                st = real_lstat(path)
                if os.path.abspath(path) != os.path.abspath(str(p)):
                    return st
                return types.SimpleNamespace(
                    st_mode=st.st_mode,
                    st_dev=st.st_dev,
                    st_ino=st.st_ino + 99999,
                )

            with mock.patch.object(os, "lstat", side_effect=swapped_lstat):
                self.assertEqual(self.mod.read_and_consume_token_file(str(p)), "f" * 64)
            self.assertTrue(p.exists(), "Swapped inode must NOT be unlinked")

    def test_send_frame_times_out_on_stalled_peer(self):
        s_client, s_server = socket.socketpair()
        try:
            s_client.setblocking(False)
            # Fill client send buffer so next send must block/timeout.
            blob = b"x" * 65536
            while True:
                try:
                    s_client.send(blob)
                except BlockingIOError:
                    break
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                self.mod.send_frame(s_client, self.mod.OP_DATA, b"Z" * 16384, timeout_s=0.15)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.5)
        finally:
            s_client.close()
            s_server.close()

    def test_main_handshake_times_out_on_stalled_server(self):
        with tempfile.TemporaryDirectory() as td:
            tok = Path(td) / "hs.tok"
            tok.write_text("1" * 64, encoding="ascii")
            os.chmod(tok, 0o600)

            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            accepted = []
            stop_srv = threading.Event()

            def accept_and_stall():
                conn, _ = srv.accept()
                accepted.append(conn)
                stop_srv.wait(timeout=2.0)

            t = threading.Thread(target=accept_and_stall, daemon=True)
            t.start()
            try:
                t0 = time.monotonic()
                with mock.patch.object(self.mod, "CONNECT_HANDSHAKE_TIMEOUT_S", 0.25), \
                    mock.patch.dict(os.environ, {"CHAOS_DESKTOP_ATTACH_TOKEN_FILE": str(tok)}), \
                    mock.patch.object(sys, "argv", ["posix_desktop_attach.py", str(port)]):
                    rc = self.mod.main()
                elapsed = time.monotonic() - t0
                self.assertEqual(rc, 1)
                self.assertLess(elapsed, 1.5)
            finally:
                stop_srv.set()
                for conn in accepted:
                    conn.close()
                srv.close()
                t.join(timeout=1.5)

    def test_main_handshake_returns_1_on_py39_socket_timeout(self):
        class Py39SocketTimeout(OSError):
            pass

        with tempfile.TemporaryDirectory() as td:
            tok = Path(td) / "hs39.tok"
            tok.write_text("2" * 64, encoding="ascii")
            os.chmod(tok, 0o600)

            fake_sock = mock.MagicMock()
            fake_sock.connect.side_effect = Py39SocketTimeout("timed out")
            with mock.patch.object(socket, "socket", return_value=fake_sock), \
                mock.patch.object(socket, "timeout", Py39SocketTimeout), \
                mock.patch.dict(os.environ, {"CHAOS_DESKTOP_ATTACH_TOKEN_FILE": str(tok)}), \
                mock.patch.object(sys, "argv", ["posix_desktop_attach.py", "12345"]):
                self.assertEqual(self.mod.main(), 1)


class TmuxRawBridgeSafetyTest(unittest.TestCase):
    def test_exit_status_path_removed_and_signal_handler_async_signal_safe(self):
        src = TMUX_BRIDGE_PATH.read_text(encoding="utf-8")
        self.assertNotIn("exit_status_path", src)
        self.assertIn('tempfile.mkdtemp(prefix=f"chaosterm-tmux-{expected_uid}-")', src)

        tree = _parse_ast(TMUX_BRIDGE_PATH)
        handler = _extract_top_level_func(tree, "_handle_bridge_shutdown")
        called = _called_names(handler)
        forbidden = {
            "subprocess.run",
            "run",
            "restore_tmux_exit_options",
            "terminate_attach_client",
            "unlink_fifo_quietly",
            "waitpid",
            "os.waitpid",
            "sleep",
            "time.sleep",
            "set",
            "stop_event.set",
            "logging",
        }
        self.assertFalse(called & forbidden, f"Unsafe calls in _handle_bridge_shutdown: {called & forbidden}")
        self.assertIn("os.write", called)

    def test_default_bp_cmds_covers_all_providers(self):
        tree = _parse_ast(TMUX_BRIDGE_PATH)
        assign = _extract_top_level_assign(tree, "default_bp_cmds")
        vals = set(ast.literal_eval(assign.value))
        expected = {
            "agy",
            "antigravity",
            "claude",
            "claude-code",
            "codex",
            "codex-cli",
            "grok",
            "grok-cli",
            "grok-build",
            "copilot",
            "gh-copilot",
            "opencode",
            "opencode-ai",
            "cursor",
            "cursor-agent",
            "node",
        }
        self.assertTrue(expected.issubset(vals), f"Missing providers: {expected - vals}")

    @unittest.skipIf(os.name == "nt", "POSIX-only FIFO/uid test")
    def test_private_fifo_dir_and_open_fifo_verified(self):
        uid = os.getuid()
        ns = {"tempfile": tempfile, "os": os, "stat": stat}
        create_dir = _compile_func(TMUX_BRIDGE_PATH, "create_private_fifo_dir", ns)
        open_fifo = _compile_func(TMUX_BRIDGE_PATH, "open_fifo_verified", ns)

        dpath = create_dir(uid)
        try:
            st = os.lstat(dpath)
            self.assertTrue(os.path.basename(dpath).startswith(f"chaosterm-tmux-{uid}-"))
            self.assertTrue(stat.S_ISDIR(st.st_mode))
            self.assertFalse(stat.S_ISLNK(st.st_mode))
            self.assertEqual(st.st_uid, uid)
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o700)

            reg = Path(dpath) / "regular.txt"
            reg.write_text("not a fifo", encoding="utf-8")
            with self.assertRaises(PermissionError):
                open_fifo(str(reg), os.O_RDONLY | os.O_NONBLOCK, uid)

            fifo = Path(dpath) / "real.fifo"
            os.mkfifo(fifo, 0o600)
            link = Path(dpath) / "link.fifo"
            os.symlink(fifo, link)
            with self.assertRaises(OSError) as ctx:
                open_fifo(str(link), os.O_RDONLY | os.O_NONBLOCK, uid)
            self.assertEqual(ctx.exception.errno, errno.ELOOP)

            rfd = open_fifo(str(fifo), os.O_RDONLY | os.O_NONBLOCK, uid)
            try:
                wfd = open_fifo(str(fifo), os.O_WRONLY | os.O_NONBLOCK, uid)
                os.close(wfd)
            finally:
                os.close(rfd)
        finally:
            shutil.rmtree(dpath, ignore_errors=True)

    def test_fifo_to_stdout_retries_on_eintr(self):
        reads = iter(
            [
                InterruptedError(errno.EINTR, "interrupted"),
                OSError(errno.EINTR, "interrupted os"),
                b"hello",
                b"",
            ]
        )
        written = []

        def fake_read(_fd, _n):
            item = next(reads)
            if isinstance(item, BaseException):
                raise item
            return item

        def fake_write_all(_fd, data):
            written.append(data)

        ns = {
            "os": types.SimpleNamespace(read=fake_read),
            "errno": errno,
            "fifo_fd": 99,
            "write_all": fake_write_all,
        }
        fn = _compile_func(TMUX_BRIDGE_PATH, "fifo_to_stdout", ns)
        fn()
        self.assertEqual(written, [b"hello"])

    @unittest.skipIf(os.name == "nt", "POSIX-only non-blocking pipe test")
    def test_read_nonblocking_caps_bytes_and_leaves_excess_in_pipe(self):
        tree = _parse_ast(TMUX_BRIDGE_PATH)
        max_assign = _extract_top_level_assign(tree, "MAX_BOOTSTRAP_BYTES")
        const_ns = {}
        exec(compile(ast.Module(body=[max_assign], type_ignores=[]), str(TMUX_BRIDGE_PATH), "exec"), {"__builtins__": {}}, const_ns)
        max_bootstrap = const_ns["MAX_BOOTSTRAP_BYTES"]
        self.assertIsInstance(max_bootstrap, int)
        self.assertGreater(max_bootstrap, 0)
        read_nb = _compile_func(
            TMUX_BRIDGE_PATH,
            "read_nonblocking",
            {"os": os, "errno": errno, "MAX_BOOTSTRAP_BYTES": max_bootstrap},
        )
        rfd, wfd = os.pipe()
        try:
            os.set_blocking(rfd, False)
            os.set_blocking(wfd, False)
            self.assertEqual(read_nb(rfd, max_bytes=4), (b"", False))
            os.write(wfd, b"abc")
            self.assertEqual(read_nb(rfd, max_bytes=0), (b"", True))
            self.assertEqual(read_nb(rfd, max_bytes=10), (b"abc", False))
            os.write(wfd, b"wxyz")
            self.assertEqual(read_nb(rfd, max_bytes=4), (b"wxyz", True))
            self.assertEqual(read_nb(rfd, max_bytes=4), (b"", False))
            os.write(wfd, b"abcdefghij")
            self.assertEqual(read_nb(rfd, max_bytes=4), (b"abcd", True))
            self.assertEqual(read_nb(rfd, max_bytes=64), (b"efghij", False))
        finally:
            os.close(rfd)
            os.close(wfd)

    def test_merge_history_and_fifo_edge_cases(self):
        merge = _compile_func(TMUX_BRIDGE_PATH, "_merge_history_and_fifo", {})
        # Empty inputs
        self.assertEqual(merge(b"", b""), b"")
        self.assertEqual(merge(b"hist", b""), b"hist")
        self.assertEqual(merge(b"", b"fifo"), b"fifo")
        # CRLF tail overlap & blank-line-only overlap preserved
        self.assertEqual(merge(b"line1\nline2", b"line2\r\n"), b"line1\nline2\r\n")
        self.assertEqual(merge(b"abc", b"abc\r\n"), b"abc\r\n")
        self.assertEqual(merge(b"abc", b"\r\n"), b"abc\r\n")
        self.assertEqual(merge(b"A\r\n", b"\r\nB\r\n"), b"A\r\n\r\nB\r\n")
        # 1-byte guard: skip accidental 1-byte overlap unless full history is 1 byte
        self.assertEqual(merge(b"abcd", b"dXYZ"), b"abcddXYZ")
        self.assertEqual(merge(b"pass", b"s"), b"passs")
        self.assertEqual(merge(b"d", b"dXYZ"), b"dXYZ")
        self.assertEqual(merge(b"A", b"A\r\n"), b"A\r\n")
        # Repeated line & non-matching divergence
        self.assertEqual(merge(b"dup\ndup\n", b"dup\nNEXT"), b"dup\ndup\nNEXT")
        self.assertEqual(merge(b"aaa\nbbb\n", b"aaa\nccc\n"), b"aaa\nbbb\naaa\nccc\n")
        self.assertEqual(merge(b"prefix-1234", b"prefix-5678"), b"prefix-1234prefix-5678")
        # ANSI divergence vs ANSI overlap
        self.assertEqual(
            merge(b"\x1b[31mhi\x1b[0m", b"\x1b[32mhi\x1b[0m"),
            b"\x1b[31mhi\x1b[0m\x1b[32mhi\x1b[0m",
        )
        self.assertEqual(merge(b"prompt \x1b[32mok", b"\x1b[32mok\r\n"), b"prompt \x1b[32mok\r\n")

    @unittest.skipIf(os.name == "nt", "POSIX-only uid/FIFO dir test")
    def test_cleanup_stale_fifos_reaps_only_old_empty_dirs(self):
        uid = os.getuid()
        prefix = f"chaosterm-tmux-{uid}-"
        with tempfile.TemporaryDirectory() as td:
            old_empty = Path(td) / f"{prefix}oldempty"
            old_empty.mkdir(mode=0o700)
            old_ts = time.time() - 120.0
            os.utime(old_empty, (old_ts, old_ts))

            fresh_empty = Path(td) / f"{prefix}freshempty"
            fresh_empty.mkdir(mode=0o700)

            unrelated = Path(td) / "unrelated-old"
            unrelated.mkdir(mode=0o700)
            os.utime(unrelated, (old_ts, old_ts))

            ns = {"_TMP_DIR": td, "uid": uid, "fifo_prefix": prefix, "os": os, "stat": stat, "time": time}
            cleanup = _compile_func(TMUX_BRIDGE_PATH, "_cleanup_stale_fifos", ns)
            cleanup()

            self.assertFalse(old_empty.exists(), "Empty FIFO dir older than 60s must be reaped")
            self.assertTrue(fresh_empty.exists(), "Fresh empty FIFO dir must be kept")
            self.assertTrue(unrelated.exists(), "Unrelated dir must not be touched")

    def _run_with_fake_tmux(self, pane_cmd, send_sigterm=False, sigterm_before_pipe_pane=False):
        with tempfile.TemporaryDirectory() as td:
            tmp_sub = Path(td) / "tmp"
            tmp_sub.mkdir(mode=0o700)
            log_file = Path(td) / "tmux.log"
            fake_tmux = Path(td) / "fake_tmux.py"
            fake_tmux.write_text(
                f"""#!/usr/bin/env python3
import os, signal, sys
args = sys.argv[1:]
with open({str(log_file)!r}, "a", encoding="utf-8") as lf:
    lf.write(" ".join(args) + "\\n")
if "list-panes" in args:
    if {str(sigterm_before_pipe_pane)!r} == "True":
        os.kill(os.getppid(), signal.SIGTERM)
    print(f"%1\\t1\\t1\\t0\\t\\t0\\t0\\t1\\t{pane_cmd}")
elif "show-options" in args:
    print("off")
elif "display-message" in args:
    fmt = args[-1]
    if "window_width" in fmt:
        print("80,24")
    elif "cursor_y" in fmt:
        print("0")
    elif "pane_dead" in fmt:
        if {str(send_sigterm)!r} == "True":
            print("0\\t\\t\\t%1")
        else:
            print("1\\t0\\t\\t%1")
elif "capture-pane" in args:
    sys.stdout.buffer.write(b"READY\\n")
elif "attach-session" in args:
    if {str(send_sigterm)!r} == "True":
        signal.pause()
""",
                encoding="utf-8",
            )
            os.chmod(fake_tmux, 0o700)

            env = os.environ.copy()
            env["CHAOSTERM_TMUX_BIN"] = str(fake_tmux)
            env["TMPDIR"] = str(tmp_sub)
            proc = subprocess.Popen(
                [sys.executable, str(TMUX_BRIDGE_PATH), "80", "24", td, "sock", "sess", "external", "0"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            try:
                if send_sigterm:
                    # Bootstrap header is emitted only after private 0700 FIFO dir is created and signal handlers installed.
                    hdr = bytearray()
                    hdr_deadline = time.monotonic() + 3.0
                    while len(hdr) < 12 and time.monotonic() < hdr_deadline:
                        ready, _, _ = select.select([proc.stdout], [], [], max(0.01, hdr_deadline - time.monotonic()))
                        if not ready:
                            break
                        chunk = os.read(proc.stdout.fileno(), 12 - len(hdr))
                        if not chunk:
                            break
                        hdr.extend(chunk)
                    self.assertEqual(len(hdr), 12)
                    dirs = [p for p in tmp_sub.iterdir() if p.name.startswith(f"chaosterm-tmux-{os.getuid()}-")]
                    self.assertEqual(len(dirs), 1, f"Expected private FIFO dir, got: {dirs}")
                    self.assertEqual(stat.S_IMODE(os.lstat(dirs[0]).st_mode), 0o700)
                    proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=5.0)
                if not send_sigterm and not sigterm_before_pipe_pane:
                    hdr = out[:12]
                    self.assertEqual(hdr[:7], b"\x00CHAOST")
                    plen = struct.unpack(">I", hdr[8:12])[0]
                    payload = out[12 : 12 + plen]
                else:
                    payload = b""
                remaining = [p for p in tmp_sub.iterdir() if p.name.startswith(f"chaosterm-tmux-{os.getuid()}-")]
                self.assertEqual(remaining, [], f"FIFO dir leaked: {remaining}")
                log_txt = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
                return proc.returncode, payload, log_txt, err.decode("utf-8", errors="replace")
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream:
                        stream.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2.0)

    @unittest.skipIf(os.name == "nt", "POSIX-only live tmux/pipe select/SIGTERM test")
    def test_live_fake_tmux_private_dir_cleanup_sigterm_and_all_provider_bp(self):
        rc, _, log_txt, err = self._run_with_fake_tmux("claude", send_sigterm=True)
        self.assertEqual(rc, 128 + signal.SIGTERM, f"stderr={err} log={log_txt}")
        self.assertIn("pipe-pane -t %1", log_txt)

        rc, _, log_txt, err = self._run_with_fake_tmux("claude", sigterm_before_pipe_pane=True)
        self.assertEqual(rc, 128 + signal.SIGTERM, f"stderr={err} log={log_txt}")
        self.assertNotIn("pipe-pane", log_txt)

        for provider in (
            "agy",
            "antigravity",
            "claude",
            "claude-code",
            "codex",
            "2.1.76",
            "node",
            "grok",
            "copilot",
            "opencode",
            "cursor",
            "cursor-agent",
        ):
            rc, payload, _, err = self._run_with_fake_tmux(provider, send_sigterm=False)
            self.assertEqual(rc, 0, f"provider={provider} stderr={err}")
            self.assertIn(b"\x1b[?2004h", payload, f"Missing bracketed paste for {provider}")

        for excluded in ("copilot-language-server", "copilot-languag"):
            rc, payload, _, err = self._run_with_fake_tmux(excluded, send_sigterm=False)
            self.assertEqual(rc, 0, f"excluded={excluded} stderr={err}")
            self.assertNotIn(b"\x1b[?2004h", payload, f"{excluded} must not trigger default BP")


class PosixPtyBridgeSafetyTest(unittest.TestCase):
    def test_term_handler_is_async_signal_safe(self):
        tree = _parse_ast(POSIX_PTY_BRIDGE_PATH)
        handler = _extract_top_level_func(tree, "_handle_bridge_term")
        called = _called_names(handler)
        forbidden = {"terminate_child_group", "waitpid", "os.waitpid", "sleep", "time.sleep", "set", "stop_event.set"}
        self.assertFalse(called & forbidden, f"Unsafe calls in _handle_bridge_term: {called & forbidden}")
        self.assertIn("os.write", called)

        src = POSIX_PTY_BRIDGE_PATH.read_text(encoding="utf-8")
        guard_idx = src.find("if _term_sig[0] != 0:")
        fork_idx = src.find("pid = os.fork()")
        self.assertGreater(guard_idx, 0)
        self.assertLess(guard_idx, fork_idx, "Must check _term_sig[0] != 0 before os.fork()")

    @unittest.skipIf(os.name == "nt", "POSIX-only SIGHUP/killpg test")
    def test_terminate_child_group_falls_back_to_kill_pid_on_esrch(self):
        calls = []

        def fake_killpg(pgid, sig):
            calls.append(("killpg", pgid, sig))
            raise ProcessLookupError(errno.ESRCH, "no pg")

        def fake_kill(target_pid, sig):
            calls.append(("kill", target_pid, sig))

        clock = [100.0]

        def fake_sleep(seconds):
            clock[0] += seconds

        ns = {
            "signal": signal,
            "reap_lock": threading.Lock(),
            "_try_reap_locked": lambda: False,
            "os": types.SimpleNamespace(killpg=fake_killpg, kill=fake_kill),
            "pid": 4321,
            "time": types.SimpleNamespace(monotonic=lambda: clock[0], sleep=fake_sleep),
        }
        fn = _compile_func(POSIX_PTY_BRIDGE_PATH, "terminate_child_group", ns)
        fn()
        self.assertIn(("killpg", 4321, signal.SIGHUP), calls)
        self.assertIn(("kill", 4321, signal.SIGHUP), calls)

    @unittest.skipIf(os.name == "nt", "POSIX-only PTY/signal bridge test")
    def test_sigterm_and_sighup_preserve_128_plus_sig(self):
        for sig in (signal.SIGTERM, signal.SIGHUP):
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(POSIX_PTY_BRIDGE_PATH),
                    "80",
                    "24",
                    tempfile.gettempdir(),
                    "/bin/sh",
                    "-c",
                    "trap '' TERM HUP; echo READY; sleep 10",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                buf = bytearray()
                deadline = time.monotonic() + 3.0
                while b"READY" not in buf and time.monotonic() < deadline:
                    ready, _, _ = select.select([proc.stdout], [], [], 0.05)
                    if ready:
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                self.assertIn(b"READY", buf)
                proc.send_signal(sig)
                rc = proc.wait(timeout=3.0)
                self.assertEqual(rc, 128 + sig)
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream:
                        stream.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2.0)

    @unittest.skipIf(os.name == "nt", "POSIX-only PTY bridge test")
    def test_child_exit_shuts_down_promptly_with_stdin_kept_open(self):
        proc = subprocess.Popen(
            [sys.executable, str(POSIX_PTY_BRIDGE_PATH), "80", "24", tempfile.gettempdir(), "/bin/sh", "-c", "exit 7"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            t0 = time.monotonic()
            rc = proc.wait(timeout=3.0)
            elapsed = time.monotonic() - t0
            self.assertEqual(rc, 7)
            self.assertLess(elapsed, 1.5)
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream:
                    stream.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)


    def test_fifo_writer_hold_opens_before_dead_pane_watchdog(self):
        source = TMUX_BRIDGE_PATH.read_text(encoding="utf-8")
        hold_at = source.find("_fifo_writer_hold_box = [open_fifo_verified(")
        close_def_at = source.find("def close_fifo_writer_hold():")
        watch_at = source.find("threading.Thread(target=dead_pane_watchdog")
        self.assertGreaterEqual(hold_at, 0, "FIFO writer hold open is missing")
        self.assertGreaterEqual(close_def_at, 0, "close_fifo_writer_hold definition is missing")
        self.assertGreaterEqual(watch_at, 0, "dead_pane_watchdog thread start is missing")
        self.assertLess(
            hold_at,
            watch_at,
            "FIFO writer hold must open before dead_pane_watchdog starts",
        )
        self.assertLess(
            close_def_at,
            watch_at,
            "close_fifo_writer_hold must be defined before dead_pane_watchdog starts",
        )

    @unittest.skipIf(os.name == "nt", "POSIX-only FIFO writer-hold runtime test")
    def test_fifo_writer_hold_stays_open_when_watchdog_wakes(self):
        uid = os.getuid()
        ns = {"tempfile": tempfile, "os": os, "stat": stat}
        create_dir = _compile_func(TMUX_BRIDGE_PATH, "create_private_fifo_dir", ns)
        open_fifo = _compile_func(TMUX_BRIDGE_PATH, "open_fifo_verified", ns)
        dpath = create_dir(uid)
        rfd = None
        wfd = None
        try:
            fifo = Path(dpath) / "hold.fifo"
            os.mkfifo(fifo, 0o600)
            rfd = open_fifo(str(fifo), os.O_RDONLY | os.O_NONBLOCK, uid)
            wfd = open_fifo(str(fifo), os.O_WRONLY | os.O_NONBLOCK, uid)
            hold_open_when_watchdog_woke = []
            watchdog_wake = threading.Event()

            def watchdog():
                watchdog_wake.wait(0.015)
                try:
                    os.fstat(wfd)
                    hold_open_when_watchdog_woke.append(True)
                except OSError:
                    hold_open_when_watchdog_woke.append(False)

            watcher = threading.Thread(target=watchdog)
            watcher.start()
            os.write(wfd, b"H")
            got = b""
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline and got != b"H":
                try:
                    chunk = os.read(rfd, 1)
                except BlockingIOError:
                    select.select([rfd], [], [], 0.005)
                    continue
                if chunk:
                    got = chunk
            watcher.join(timeout=1.0)
            self.assertEqual(got, b"H", "reader must observe the hold writer before close")
            self.assertEqual(
                hold_open_when_watchdog_woke,
                [True],
                "FIFO writer hold must still be open when the dead-pane watchdog wakes",
            )
        finally:
            if wfd is not None:
                os.close(wfd)
            if rfd is not None:
                os.close(rfd)
            shutil.rmtree(dpath, ignore_errors=True)


    def test_force_redraw_op6_throttled_in_both_bridges(self) -> None:
        import ast, struct as st, threading, types
        base = Path(__file__).resolve().parent.parent / "chaos-server/src/main/resources/bridges"
        srcs = {}
        for n, e in (("tmux_raw_bridge.py",'"refresh-client", "-t", client_tty'),("posix_pty_bridge.py","os.kill(pid, signal.SIGWINCH)")):
            s=(base/n).read_text(encoding="utf-8"); srcs[n]=s; self.assertIn("elif op == 6:",s); self.assertIn("last_fr >= 0.150",s); self.assertIn(e,s); compile(s,n,"exec")
        fn = next(x for x in ast.parse(srcs["posix_pty_bridge.py"]).body if isinstance(x, ast.FunctionDef) and x.name == "stdin_to_pty")
        fake_sig = types.SimpleNamespace(SIGWINCH=28)
        ev, seq, kills = threading.Event(), iter([st.pack(">BI", 6, 4), st.pack(">HH", 80, 24), None]), []
        ns = {"cols": 80, "rows": 24, "master_fd": 9, "pid": 42, "stop_event": ev, "struct": st, "signal": fake_sig, "fcntl": types.SimpleNamespace(ioctl=lambda *a: None), "termios": types.SimpleNamespace(TIOCSWINSZ=1), "os": types.SimpleNamespace(kill=lambda p, s: kills.append((p, s))), "time": types.SimpleNamespace(monotonic=lambda: 1.0, sleep=lambda _: None), "read_exact": lambda _fd, _n: next(seq), "terminate_child_group": ev.set, "input_cond": threading.Condition()}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), "posix_pty_bridge.py", "exec"), ns); ns["stdin_to_pty"]()
        self.assertEqual(kills, [(42, fake_sig.SIGWINCH)])

    # assert-justified: R1 #4 proved update-environment removes COLORTERM on clients without it; replaced with stricter exact single-call assertion
    def test_tmux_bridge_truecolor_env_pins_session_env_without_update_env_or_sigwinch(self) -> None:
        import ast, types
        src = (Path(__file__).resolve().parent.parent / "chaos-server/src/main/resources/bridges/tmux_raw_bridge.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        fn = next(x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name == "ensure_tmux_truecolor_env")
        calls = []

        def fake_run(cmd, capture_output=True, timeout=None):
            calls.append(list(cmd))
            return types.SimpleNamespace(returncode=0, stdout="")

        ns = {
            "subprocess": types.SimpleNamespace(run=fake_run),
            "tmux_cmd": lambda *args: ["tmux", *args],
        }
        exec(compile(ast.Module(body=[fn], type_ignores=[]), "tmux_raw_bridge.py", "exec"), ns)
        ns["ensure_tmux_truecolor_env"]("sess-1")
        self.assertEqual(calls, [["tmux", "set-environment", "-t", "sess-1", "COLORTERM", "truecolor"]])
        self.assertFalse(any("update-environment" in c or "refresh-client" in c or "SIGWINCH" in str(c) for c in calls))

    def test_tmux_handshake_da_replies_and_quiet_settle(self) -> None:
        tree = _parse_ast(TMUX_BRIDGE_PATH)
        queries_assign = _extract_top_level_assign(tree, "_HANDSHAKE_TERM_QUERIES")
        queries = ast.literal_eval(queries_assign.value)
        writes = []

        def fake_write(fd, data):
            chunk = bytes(data)
            writes.append((fd, chunk))
            return len(chunk)

        ns = {
            "_HANDSHAKE_TERM_QUERIES": queries,
            "errno": errno,
            "os": types.SimpleNamespace(write=fake_write),
        }
        reply_fn = _compile_func(TMUX_BRIDGE_PATH, "_reply_handshake_term_queries", ns)
        idle_fn = _compile_func(TMUX_BRIDGE_PATH, "_should_break_handshake_idle", ns)

        buf = bytearray(b"boot\x1b[c\x1b[>c\x1b[>q")
        replied = set()
        pending = []
        self.assertTrue(reply_fn(7, buf, replied, pending))
        self.assertFalse(reply_fn(7, buf, replied, pending))
        self.assertEqual(pending, [])
        self.assertEqual(replied, {q[0] for q in queries})
        self.assertEqual(
            writes,
            [
                (7, b"\x1b[?64;1;2;6;9;15;18;21;22c"),
                (7, b"\x1b[>41;388;0c"),
                (7, b"\x1bP>|XTerm(388)\x1b\\"),
            ],
        )

        seq_h = b"\x1b[?2004h"
        seq_l = b"\x1b[?2004l"
        self.assertFalse(idle_fn(bytearray(), seq_h, seq_l, 1.0, 2.0))
        self.assertFalse(idle_fn(bytearray(b"partial"), seq_h, seq_l, 1.0, 1.200))
        self.assertTrue(idle_fn(bytearray(b"partial"), seq_h, seq_l, 1.0, 1.255))
        self.assertTrue(idle_fn(bytearray(seq_h), seq_h, seq_l, 1.0, 1.010))
        self.assertTrue(idle_fn(bytearray(seq_l + seq_h), seq_h, seq_l, 1.0, 1.010))
        # A lone ?2004l (or ?2004l after ?2004h) must wait for the 250ms quiet settle window.
        self.assertFalse(idle_fn(bytearray(seq_l), seq_h, seq_l, 1.0, 1.150))
        self.assertTrue(idle_fn(bytearray(seq_l), seq_h, seq_l, 1.0, 1.255))
        self.assertFalse(idle_fn(bytearray(seq_h + seq_l), seq_h, seq_l, 1.0, 1.150))
        self.assertTrue(idle_fn(bytearray(seq_h + seq_l), seq_h, seq_l, 1.0, 1.255))

    def test_tmux_handshake_da_replies_partial_writes_and_eagain(self) -> None:
        tree = _parse_ast(TMUX_BRIDGE_PATH)
        queries_assign = _extract_top_level_assign(tree, "_HANDSHAKE_TERM_QUERIES")
        queries = ast.literal_eval(queries_assign.value)
        delivered = bytearray()
        call_idx = [0]
        # Scripted non-blocking responses: partial writes, BlockingIOError, EAGAIN, partial splits.
        outcomes = [
            4,
            BlockingIOError(errno.EAGAIN, "would block"),
            5,
            OSError(errno.EAGAIN, "try again"),
            "all",
            3,
            BlockingIOError(errno.EAGAIN, "would block"),
            "all",
            2,
            OSError(errno.EWOULDBLOCK, "would block"),
            5,
            "all",
        ]

        def flaky_write(_fd, data):
            idx = call_idx[0]
            call_idx[0] += 1
            step = outcomes[idx] if idx < len(outcomes) else "all"
            if isinstance(step, BaseException):
                raise step
            n = len(data) if step == "all" else min(step, len(data))
            delivered.extend(data[:n])
            return n

        ns = {
            "_HANDSHAKE_TERM_QUERIES": queries,
            "errno": errno,
            "os": types.SimpleNamespace(write=flaky_write),
        }
        reply_fn = _compile_func(TMUX_BRIDGE_PATH, "_reply_handshake_term_queries", ns)

        buf = bytearray(b"init\x1b[c\x1b[>c\x1b[>q")
        replied = set()
        pending = []

        # First call writes 4 bytes of DA1 then hits BlockingIOError: DA1 must NOT be in replied.
        reply_fn(7, buf, replied, pending)
        self.assertEqual(replied, set())
        self.assertEqual(len(pending), 3)

        # Retry until drained; repeat one extra time to prove zero duplicate bytes.
        for _ in range(10):
            reply_fn(7, buf, replied, pending)
        reply_fn(7, buf, replied, pending)

        expected = b"".join(reply for _, reply in queries)
        self.assertEqual(bytes(delivered), expected)
        self.assertEqual(pending, [])
        self.assertEqual(replied, {needle for needle, _ in queries})

    @unittest.skipIf(os.name == "nt", "POSIX-only delayed handshake test")
    def test_tmux_handshake_captures_delayed_2004h_after_2004l_and_da_reply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_sub = Path(td) / "tmp"
            tmp_sub.mkdir(mode=0o700)
            fake_tmux = Path(td) / "fake_tmux_delayed_bp.py"
            fake_tmux.write_text(
                """#!/usr/bin/env python3
import os, select, sys, time, tty
args = sys.argv[1:]
if "list-panes" in args:
    print("%1\\t1\\t1\\t0\\t\\t1\\t1\\t0\\tpython3")
elif "show-options" in args:
    print("off")
elif "display-message" in args:
    fmt = args[-1]
    if "window_width" in fmt:
        print("120,36")
    elif "cursor_y" in fmt:
        print("0")
    elif "pane_dead" in fmt:
        print("1\\t0\\t\\t%1")
elif "capture-pane" in args:
    sys.stdout.buffer.write(b"READY_TUI>\\n")
elif "attach-session" in args:
    # Real tmux switches its client TTY to raw mode before issuing DA/XTVERSION queries.
    tty.setraw(0)
    # Simulate macOS Homebrew tmux emitting ?2004l + DA/XTVERSION first, waiting for reply,
    # then pausing > 50ms before enabling ?2004h (which previously broke early on ?2004l).
    os.write(1, b"\\x1b[?1049h\\x1b[?2004l\\x1b[c\\x1b[>c\\x1b[>q")
    buf = bytearray()
    deadline = time.monotonic() + 1.0
    while b"XTerm(388)" not in buf and time.monotonic() < deadline:
        r, _, _ = select.select([0], [], [], 0.05)
        if r:
            chunk = os.read(0, 4096)
            if not chunk:
                break
            buf.extend(chunk)
    if b"XTerm(388)" not in buf:
        sys.exit(9)
    time.sleep(0.060)
    os.write(1, b"\\x1b[?2004h")
    time.sleep(0.05)
""",
                encoding="utf-8",
            )
            os.chmod(fake_tmux, 0o700)

            env = os.environ.copy()
            env["CHAOSTERM_TMUX_BIN"] = str(fake_tmux)
            env["TMPDIR"] = str(tmp_sub)
            proc = subprocess.Popen(
                [sys.executable, str(TMUX_BRIDGE_PATH), "120", "36", td, "sock", "claude", "external", "0"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            try:
                out, err = proc.communicate(timeout=5.0)
                self.assertEqual(proc.returncode, 0, f"stderr={err.decode('utf-8', errors='replace')}")
                hdr = out[:12]
                self.assertEqual(hdr[:7], b"\x00CHAOST")
                plen = struct.unpack(">I", hdr[8:12])[0]
                payload = out[12 : 12 + plen]
                self.assertIn(b"\x1b[?2004h", payload, f"Delayed ?2004h after ?2004l lost: {payload!r}")
                self.assertIn(b"\x1b[?1049h", payload)
                self.assertIn(b"\x1b[?1h", payload)
                self.assertIn(b"\x1b[?25l", payload)
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream:
                        stream.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2.0)

    def test_tmux_bridge_truecolor_overrides_and_stale_pane_detection(self) -> None:
        src = TMUX_BRIDGE_PATH.read_text(encoding="utf-8")
        self.assertIn("def ensure_tmux_truecolor_overrides(target=None):", src)
        self.assertIn('("terminal-overrides", ",*:Tc", "*:Tc")', src)
        self.assertIn('("terminal-features", ",*:RGB", "*:RGB")', src)
        self.assertIn("ensure_tmux_truecolor_overrides(tmux_target)", src)
        self.assertIn("def is_pane_colorterm_stale(target):", src)

        calls = []
        server_opts = {"terminal-overrides": "", "terminal-features": ""}

        def fake_override_run(cmd, capture_output=True, text=False, timeout=None):
            calls.append(list(cmd))
            if len(cmd) >= 4 and cmd[1] == "show-options" and cmd[2] == "-sv":
                return types.SimpleNamespace(returncode=0, stdout=server_opts.get(cmd[3], ""))
            if len(cmd) >= 5 and cmd[1] == "set-option" and cmd[2] == "-sa":
                server_opts[cmd[3]] = server_opts.get(cmd[3], "") + cmd[4] + "\n"
            return types.SimpleNamespace(returncode=0, stdout="")

        overrides_fn = _compile_func(
            TMUX_BRIDGE_PATH,
            "ensure_tmux_truecolor_overrides",
            {
                "subprocess": types.SimpleNamespace(run=fake_override_run),
                "tmux_cmd": lambda *args: ["tmux", *args],
            },
        )
        overrides_fn("sess-rgb")
        self.assertEqual(
            calls,
            [
                ["tmux", "show-options", "-sv", "terminal-overrides"],
                ["tmux", "set-option", "-sa", "terminal-overrides", ",*:Tc"],
                ["tmux", "show-options", "-sv", "terminal-features"],
                ["tmux", "set-option", "-sa", "terminal-features", ",*:RGB"],
            ],
        )
        # Second call must be strictly idempotent (zero duplicate set-option -sa appends).
        calls.clear()
        overrides_fn("sess-rgb")
        self.assertEqual(
            calls,
            [
                ["tmux", "show-options", "-sv", "terminal-overrides"],
                ["tmux", "show-options", "-sv", "terminal-features"],
            ],
        )

        # Behavioral tests for is_pane_colorterm_stale
        def _run_stale_check(returncode, stdout, environ_bytes):
            def fake_pid_run(cmd, capture_output=True, text=True, timeout=None):
                return types.SimpleNamespace(returncode=returncode, stdout=stdout)

            opened = []

            def fake_open(path, mode="rb"):
                opened.append((path, mode))
                return mock.mock_open(read_data=environ_bytes)()

            stale_fn = _compile_func(
                TMUX_BRIDGE_PATH,
                "is_pane_colorterm_stale",
                {
                    "subprocess": types.SimpleNamespace(run=fake_pid_run),
                    "tmux_cmd": lambda *args: ["tmux", *args],
                    "open": fake_open,
                },
            )
            return stale_fn("sess-rgb"), opened

        res_fresh, opened_fresh = _run_stale_check(0, "1234\n", b"TERM=xterm\x00COLORTERM=truecolor\x00")
        self.assertIs(res_fresh, False)
        self.assertEqual(opened_fresh, [("/proc/1234/environ", "rb")])

        res_stale, opened_stale = _run_stale_check(0, "5678\n", b"TERM=xterm\x00COLORTERM=24bit\x00")
        self.assertIs(res_stale, True)
        self.assertEqual(opened_stale, [("/proc/5678/environ", "rb")])

        res_bad_rc, opened_bad_rc = _run_stale_check(1, "999\n", b"")
        self.assertIsNone(res_bad_rc)
        self.assertEqual(opened_bad_rc, [])

        res_bad_pid, opened_bad_pid = _run_stale_check(0, "not-a-pid", b"")
        self.assertIsNone(res_bad_pid)
        self.assertEqual(opened_bad_pid, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
