#!/usr/bin/env python3
import atexit
import collections
import errno
import fcntl
import os
import pty
import re
import select
import shlex
import shutil
import signal
import stat
import tempfile
import struct
import subprocess
import sys
import termios
import threading
import time
import uuid

cols = max(1, int(sys.argv[1]))
rows = max(1, int(sys.argv[2]))
cwd = sys.argv[3]
tmux_sock = sys.argv[4]
tmux_target = sys.argv[5]
session_kind = sys.argv[6] if len(sys.argv) > 6 else "external"
pre_armed_roe = (len(sys.argv) > 7 and sys.argv[7] == "1")


_SEARCH_PATH = os.environ.get("PATH", "") + ":/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
_TMUX_BIN = os.environ.get("CHAOSTERM_TMUX_BIN") or shutil.which("tmux", path=_SEARCH_PATH) or "tmux"
_TMP_DIR = tempfile.gettempdir()


def tmux_cmd(*args):
    base = [_TMUX_BIN]
    if tmux_sock:
        base.extend(["-L", tmux_sock])
    base.extend(args)
    return base


uid = os.getuid() if hasattr(os, "getuid") else 0
fifo_prefix = f"chaosterm-tmux-{uid}-"


def _cleanup_stale_fifos():
    try:
        for fname in os.listdir(_TMP_DIR):
            if not fname.startswith(fifo_prefix):
                continue
            full_path = os.path.join(_TMP_DIR, fname)
            try:
                lst = os.lstat(full_path)
            except OSError:
                continue
            if stat.S_ISLNK(lst.st_mode) or lst.st_uid != uid:
                continue
            if fname.endswith(".fifo") and stat.S_ISFIFO(lst.st_mode):
                rem = fname[len(fifo_prefix) : -5]
                dpid_str = rem.split("-", 1)[0]
                if dpid_str.isdigit():
                    dpid = int(dpid_str)
                    if dpid != os.getpid():
                        try:
                            os.kill(dpid, 0)
                        except ProcessLookupError:
                            try:
                                os.unlink(full_path)
                            except OSError:
                                pass
                        except PermissionError:
                            pass
            elif stat.S_ISDIR(lst.st_mode):
                try:
                    entries = os.listdir(full_path)
                except OSError:
                    continue
                if len(entries) == 0:
                    if (time.time() - lst.st_mtime) > 60.0:
                        try:
                            os.rmdir(full_path)
                        except OSError:
                            pass
                    continue
                if len(entries) != 1 or not entries[0].startswith(fifo_prefix) or not entries[0].endswith(".fifo"):
                    continue
                rem = entries[0][len(fifo_prefix) : -5]
                dpid_str = rem.split("-", 1)[0]
                if not dpid_str.isdigit():
                    continue
                dpid = int(dpid_str)
                if dpid == os.getpid():
                    continue
                try:
                    os.kill(dpid, 0)
                except ProcessLookupError:
                    try:
                        child_path = os.path.join(full_path, entries[0])
                        cst = os.lstat(child_path)
                        if not stat.S_ISLNK(cst.st_mode) and cst.st_uid == uid and stat.S_ISFIFO(cst.st_mode):
                            os.unlink(child_path)
                            os.rmdir(full_path)
                    except OSError:
                        pass
                except PermissionError:
                    pass
    except Exception:
        pass


def create_private_fifo_dir(expected_uid):
    dpath = tempfile.mkdtemp(prefix=f"chaosterm-tmux-{expected_uid}-")
    os.chmod(dpath, 0o700)
    st = os.lstat(dpath)
    if (
        not stat.S_ISDIR(st.st_mode)
        or stat.S_ISLNK(st.st_mode)
        or st.st_uid != expected_uid
        or (stat.S_IMODE(st.st_mode) & 0o077) != 0
    ):
        raise PermissionError(f"Unsafe tmux FIFO directory: {dpath}")
    return dpath


def open_fifo_verified(path, flags, expected_uid):
    open_flags = flags | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, open_flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISFIFO(st.st_mode) or st.st_uid != expected_uid:
            raise PermissionError(f"Unsafe tmux FIFO: {path}")
        return fd
    except Exception:
        os.close(fd)
        raise


_sig_r, _sig_w = os.pipe()
os.set_blocking(_sig_r, False)
os.set_blocking(_sig_w, False)
_SIG_WAKE_BYTE = b"x"
_shutdown_sig = [0]


def _handle_bridge_shutdown(signum, frame):
    if _shutdown_sig[0] == 0:
        _shutdown_sig[0] = signum
    try:
        os.write(_sig_w, _SIG_WAKE_BYTE)
    except OSError:
        pass


signal.signal(signal.SIGTERM, _handle_bridge_shutdown)
signal.signal(signal.SIGHUP, _handle_bridge_shutdown)

threading.Thread(target=_cleanup_stale_fifos, daemon=True).start()

run_token = f"{uid}-{os.getpid()}-{uuid.uuid4().hex[:10]}"
fifo_dir = create_private_fifo_dir(uid)
fifo_path = os.path.join(fifo_dir, f"chaosterm-tmux-{run_token}.fifo")


def unlink_fifo_quietly():
    try:
        os.unlink(fifo_path)
    except OSError:
        pass
    try:
        os.rmdir(fifo_dir)
    except OSError:
        pass


atexit.register(unlink_fifo_quietly)
if _shutdown_sig[0] != 0:
    unlink_fifo_quietly()
    sys.exit(128 + _shutdown_sig[0])
os.mkfifo(fifo_path, 0o600)
os.chmod(fifo_path, 0o600)
fifo_fd = open_fifo_verified(fifo_path, os.O_RDONLY | os.O_NONBLOCK, uid)

def query_live_active_pane():
    try:
        lp = subprocess.run(
            tmux_cmd(
                "list-panes",
                "-s",
                "-t",
                tmux_target,
                "-F",
                "#{pane_id}\t#{window_active}\t#{pane_active}\t#{pane_in_mode}\t#{pane_mode}\t#{alternate_on}\t#{keypad_cursor_flag}\t#{cursor_flag}\t#{pane_current_command}\t#{mouse_any_flag}\t#{mouse_sgr_flag}",
            ),
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if lp.returncode == 0 and lp.stdout:
            active_both = None
            active_pane_only = None
            first_pane = None
            for pln in lp.stdout.splitlines():
                pp = pln.rstrip("\r\n").split("\t", 10)
                if len(pp) >= 9 and pp[0].strip().startswith("%"):
                    if first_pane is None:
                        first_pane = pp
                    if pp[1].strip() == "1" and pp[2].strip() == "1":
                        active_both = pp
                        break
                    if pp[2].strip() == "1" and active_pane_only is None:
                        active_pane_only = pp
            chosen = active_both or active_pane_only or first_pane
            if chosen is not None:
                return {
                    "pane_id": chosen[0].strip(),
                    "in_mode": chosen[3].strip() == "1",
                    "pane_mode": chosen[4].strip(),
                    "alt_on": chosen[5].strip() == "1",
                    "decckm_on": chosen[6].strip() == "1",
                    "cursor_hidden": chosen[7].strip() == "0",
                    "pane_cmd": os.path.basename(chosen[8].strip()).lstrip("-").lower(),
                    "mouse_any_on": len(chosen) >= 10 and chosen[9].strip() == "1",
                    "mouse_sgr_on": len(chosen) >= 11 and chosen[10].strip() == "1",
                }
    except Exception:
        pass
    return None


def _is_non_exiting_copy_mode_scroll_input(data):
    """Returns True when data consists solely of scroll/nav input that must preserve tmux copy-mode."""
    if not data:
        return False
    i = 0
    end = len(data)
    matched = 0
    while i < end:
        b = data[i]
        if b in (0x02, 0x04, 0x06, 0x15):
            i += 1
            matched += 1
            continue
        if b != 0x1B or i + 2 >= end:
            return False
        b1 = data[i + 1]
        if b1 == ord("O"):
            if data[i + 2] in (ord("A"), ord("B")):
                i += 3
                matched += 1
                continue
            return False
        if b1 != ord("["):
            return False
        b2 = data[i + 2]
        if b2 in (ord("A"), ord("B")):
            i += 3
            matched += 1
            continue
        if b2 in (ord("5"), ord("6")) and i + 3 < end and data[i + 3] == ord("~"):
            i += 4
            matched += 1
            continue
        if b2 == ord("M"):
            if i + 5 >= end:
                return False
            cb = data[i + 3]
            if (cb & ~0x1C) in (0x60, 0x61):
                i += 6
                matched += 1
                continue
            return False
        if b2 == ord("<"):
            p = i + 3
            btn = 0
            btn_digits = 0
            while p < end and 48 <= data[p] <= 57 and btn_digits < 4:
                btn = (btn * 10) + (data[p] - 48)
                p += 1
                btn_digits += 1
            if btn_digits == 0 or p >= end or data[p] != ord(";") or (btn & ~0x1C) not in (64, 65):
                return False
            p += 1
            col_digits = 0
            while p < end and 48 <= data[p] <= 57 and col_digits < 5:
                p += 1
                col_digits += 1
            if col_digits == 0 or p >= end or data[p] != ord(";"):
                return False
            p += 1
            row_digits = 0
            while p < end and 48 <= data[p] <= 57 and row_digits < 5:
                p += 1
                row_digits += 1
            if row_digits == 0 or p >= end or data[p] not in (ord("M"), ord("m")):
                return False
            i = p + 1
            matched += 1
            continue
        return False
    return matched > 0


def prepare_active_pane_for_mobile_input(min_interval_sec=0.12, preserve_copy_mode=False, _state=[0.0, "", False]):
    now_m = time.monotonic()
    prev_preserved = bool(_state[2])
    if (
        (now_m - _state[0]) < min_interval_sec
        and _state[1]
        and (preserve_copy_mode or not prev_preserved)
    ):
        return _state[1]
    info = query_live_active_pane()
    _state[0] = now_m
    _state[2] = bool(preserve_copy_mode)
    if info and info.get("pane_id"):
        pid_live = info["pane_id"]
        _state[1] = pid_live
        pmode = info.get("pane_mode", "")
        if (not preserve_copy_mode) and (
            pmode in ("copy-mode", "view-mode") or (info.get("in_mode") and "mode" in pmode)
        ):
            try:
                subprocess.run(
                    tmux_cmd("copy-mode", "-q", "-t", pid_live),
                    capture_output=True,
                    timeout=1.0,
                )
            except Exception:
                pass
        return pid_live
    return _state[1] or pane_target


def fallback_tmux_send_keys_bytes(raw_bytes):
    if not raw_bytes:
        return True
    try:
        hs = subprocess.run(tmux_cmd("has-session", "-t", tmux_target), capture_output=True, timeout=1.0)
        if hs.returncode != 0:
            return False
        preserve_copy = _is_non_exiting_copy_mode_scroll_input(raw_bytes)
        target_p = prepare_active_pane_for_mobile_input(
            min_interval_sec=0.0, preserve_copy_mode=preserve_copy
        )
        off = 0
        n = len(raw_bytes)
        while off < n:
            sl = raw_bytes[off : off + 256]
            hex_args = [f"{b:02x}" for b in sl]
            r = subprocess.run(
                tmux_cmd("send-keys", "-t", target_p, "-H", *hex_args),
                capture_output=True,
                timeout=2.0,
            )
            if r.returncode != 0:
                return False
            off += len(sl)
        return True
    except Exception:
        return False


_init_pane = query_live_active_pane()
root_pane_id = _init_pane["pane_id"] if _init_pane else ""
alt_on = _init_pane["alt_on"] if _init_pane else False
decckm_on = _init_pane["decckm_on"] if _init_pane else False
cursor_hidden = _init_pane["cursor_hidden"] if _init_pane else False
pane_cmd_name = _init_pane["pane_cmd"] if _init_pane else ""
mouse_any_on = _init_pane.get("mouse_any_on", False) if _init_pane else False
mouse_sgr_on = _init_pane.get("mouse_sgr_on", False) if _init_pane else False
if _init_pane and (_init_pane["pane_mode"] in ("copy-mode", "view-mode")):
    try:
        subprocess.run(tmux_cmd("copy-mode", "-q", "-t", root_pane_id), capture_output=True, timeout=1.0)
    except Exception:
        pass

pane_target = root_pane_id if root_pane_id else tmux_target
managed_remain_on_exit = pre_armed_roe
exit_opts_restored = [False]
_exit_opts_lock = threading.Lock()
captured_exit_code = [None]
reap_lock = threading.Lock()
_terminate_lock = threading.Lock()
try:
    roe_args = (
        ["show-options", "-p", "-v", "-t", root_pane_id, "remain-on-exit"]
        if root_pane_id
        else ["show-options", "-v", "-t", tmux_target, "remain-on-exit"]
    )
    roe_q = subprocess.run(tmux_cmd(*roe_args), capture_output=True, text=True, timeout=2.0)
    prev_roe = roe_q.stdout.strip().lower() if roe_q.returncode == 0 else ""
    if prev_roe not in ("on", "1", "true", "failed"):
        set_args = (
            ["set-option", "-p", "-t", root_pane_id, "remain-on-exit", "on"]
            if root_pane_id
            else ["set-option", "-t", tmux_target, "remain-on-exit", "on"]
        )
        subprocess.run(tmux_cmd(*set_args), capture_output=True, timeout=2.0)
        managed_remain_on_exit = True
    if managed_remain_on_exit:
        fmt_args = (
            ["set-option", "-p", "-t", root_pane_id, "remain-on-exit-format", ""]
            if root_pane_id
            else ["set-option", "-t", tmux_target, "remain-on-exit-format", ""]
        )
        subprocess.run(tmux_cmd(*fmt_args), capture_output=True, timeout=1.5)
except Exception:
    pass


def check_and_reap_dead_pane(kill_when_dead=True):
    with reap_lock:
        if captured_exit_code[0] is not None:
            return True
        code = None
        pid_cur = ""
        for _ in range(80):
            dp = subprocess.run(
                tmux_cmd(
                    "display-message",
                    "-p",
                    "-t",
                    pane_target,
                    "#{pane_dead}\t#{pane_dead_status}\t#{pane_dead_signal}\t#{pane_id}",
                ),
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if dp.returncode != 0 or not dp.stdout:
                return False
            parts = dp.stdout.rstrip("\r\n").split("\t")
            if not parts or parts[0].strip() != "1":
                return False
            pid_cur = parts[3].strip() if len(parts) > 3 else ""
            if root_pane_id and pid_cur and pid_cur != root_pane_id:
                return False
            ds = parts[1].strip() if len(parts) > 1 else ""
            dsig = parts[2].strip() if len(parts) > 2 else ""
            if ds and (ds.isdigit() or (ds.startswith("-") and ds[1:].isdigit())):
                code = int(ds) & 0xFF
                break
            if dsig and dsig.isdigit():
                code = (128 + int(dsig)) & 0xFF
                break
            try:
                subprocess.run(tmux_cmd("run-shell", "true"), capture_output=True, timeout=1.5)
            except Exception:
                pass
            time.sleep(0.015)
        captured_exit_code[0] = 0 if code is None else code
        if kill_when_dead:
            kill_target = pid_cur if pid_cur else pane_target
            try:
                subprocess.run(tmux_cmd("pipe-pane", "-t", kill_target), capture_output=True, timeout=1.5)
            except Exception:
                pass
            close_fifo_writer_hold()
            subprocess.run(tmux_cmd("kill-pane", "-t", kill_target), capture_output=True, timeout=2.0)
        return True

def restore_tmux_exit_options():
    with _exit_opts_lock:
        if exit_opts_restored[0]:
            return
        exit_opts_restored[0] = True
    if managed_remain_on_exit:
        try:
            if root_pane_id:
                subprocess.run(
                    tmux_cmd("set-option", "-p", "-u", "-t", root_pane_id, "remain-on-exit"),
                    capture_output=True,
                    timeout=1.5,
                )
                subprocess.run(
                    tmux_cmd("set-option", "-p", "-u", "-t", root_pane_id, "remain-on-exit-format"),
                    capture_output=True,
                    timeout=1.5,
                )
            subprocess.run(
                tmux_cmd("set-option", "-u", "-t", tmux_target, "remain-on-exit"),
                capture_output=True,
                timeout=1.5,
            )
            subprocess.run(
                tmux_cmd("set-option", "-u", "-t", tmux_target, "remain-on-exit-format"),
                capture_output=True,
                timeout=1.5,
            )
        except Exception:
            pass


def write_all(fd, data):
    view = memoryview(data)
    sent = 0
    while sent < len(view):
        try:
            n = os.write(fd, view[sent:])
        except InterruptedError:
            continue
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if n <= 0:
            raise OSError("short write")
        sent += n


def read_exact(fd, count):
    buf = bytearray()
    while len(buf) < count:
        chunk = os.read(fd, count - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


MAX_BOOTSTRAP_BYTES = 2 * 1024 * 1024


def read_nonblocking(fd, max_bytes=MAX_BOOTSTRAP_BYTES):
    if max_bytes <= 0:
        return b"", True
    chunks = []
    total = 0
    truncated = False
    while True:
        rem = max_bytes - total
        if rem <= 0:
            truncated = True
            break
        try:
            c = os.read(fd, min(65536, rem))
            if not c:
                break
            chunks.append(c)
            total += len(c)
        except BlockingIOError:
            break
        except OSError as e:
            if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                break
            raise
    return b"".join(chunks), truncated


def _merge_history_and_fifo(raw_history, pre_fifo):
    if not pre_fifo:
        return raw_history
    if not raw_history:
        return pre_fifo
    pre_trimmed = pre_fifo.rstrip(b"\r\n")
    if (
        pre_trimmed
        and (len(pre_trimmed) >= 2 or len(pre_trimmed) == len(raw_history))
        and raw_history.endswith(pre_trimmed)
    ):
        return raw_history + pre_fifo[len(pre_trimmed) :]
    raw_mv = memoryview(raw_history)
    pre_mv = memoryview(pre_fifo)
    raw_len = len(raw_mv)
    max_k = min(raw_len, len(pre_mv), 4096)
    for k in range(max_k, 0, -1):
        if raw_mv[raw_len - k :] == pre_mv[:k]:
            if (k >= 2 or k == raw_len) and pre_mv[:k].tobytes().strip(b"\r\n"):
                return raw_history + pre_fifo[k:]
            break
    return raw_history + pre_fifo


def query_tmux_window_size():
    try:
        res = subprocess.run(
            tmux_cmd("display-message", "-p", "-t", tmux_target, "#{window_width},#{window_height}"),
            capture_output=True,
            text=True,
            timeout=1.5,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None, None
    if res.returncode == 0:
        parts = res.stdout.strip().split(",")
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            return int(parts[0]), int(parts[1])
    return None, None


def capture_existing_history():
    end_line = None
    info = subprocess.run(
        tmux_cmd("display-message", "-p", "-t", pane_target, "#{cursor_y}"),
        capture_output=True,
        text=True,
    )
    if info.returncode == 0:
        cy = info.stdout.strip()
        if cy.isdigit():
            end_line = cy
    cap = ["capture-pane", "-e", "-J", "-p", "-S", "-20000"]
    if (not alt_on) and (end_line is not None):
        cap.extend(["-E", end_line])
    cap.extend(["-t", pane_target])
    res = subprocess.run(tmux_cmd(*cap), capture_output=True)
    if res.returncode != 0 or not res.stdout:
        return b""
    raw = res.stdout
    lf = bytes([10])
    crlf = bytes([13, 10])
    if raw.endswith(lf):
        raw = raw[:-1]
    if not raw:
        return b""
    return raw.replace(lf, crlf)


if _shutdown_sig[0] != 0:
    restore_tmux_exit_options()
    unlink_fifo_quietly()
    sys.exit(128 + _shutdown_sig[0])
subprocess.run(
    tmux_cmd("pipe-pane", "-O", "-t", pane_target, f"cat >> {shlex.quote(fifo_path)}"),
    capture_output=True,
)
raw_history = capture_existing_history()
pre_fifo, pre_fifo_truncated = read_nonblocking(fifo_fd)
if pre_fifo:
    raw_history = (
        raw_history + pre_fifo
        if pre_fifo_truncated
        else _merge_history_and_fifo(raw_history, pre_fifo)
    )
fl = fcntl.fcntl(fifo_fd, fcntl.F_GETFL)
fcntl.fcntl(fifo_fd, fcntl.F_SETFL, fl & ~os.O_NONBLOCK)

live_w, live_h = query_tmux_window_size()
init_pty_cols = live_w if (live_w and live_w > 0) else cols
init_pty_rows = live_h if (live_h and live_h > 0) else rows

if _shutdown_sig[0] != 0:
    try:
        subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=1.5)
    except Exception:
        pass
    restore_tmux_exit_options()
    unlink_fifo_quietly()
    sys.exit(128 + _shutdown_sig[0])

master_fd, slave_fd = pty.openpty()
client_tty = ""
try:
    client_tty = os.ttyname(slave_fd)
except Exception:
    client_tty = ""
winsz = struct.pack("HHHH", init_pty_rows, init_pty_cols, 0, 0)
fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsz)


def ensure_tmux_truecolor_env(target):
    """Pin COLORTERM=truecolor in the tmux session env without mutating update-environment."""
    try:
        subprocess.run(
            tmux_cmd("set-environment", "-t", target, "COLORTERM", "truecolor"),
            capture_output=True,
            timeout=0.5,
        )
    except Exception:
        pass


def ensure_tmux_truecolor_overrides(target=None):
    """Enable 24-bit RGB passthrough in tmux server options idempotently without SIGWINCH."""
    del target
    for opt_name, opt_val, marker in (
        ("terminal-overrides", ",*:Tc", "*:Tc"),
        ("terminal-features", ",*:RGB", "*:RGB"),
    ):
        try:
            cur = subprocess.run(
                tmux_cmd("show-options", "-sv", opt_name),
                capture_output=True,
                text=True,
                timeout=0.5,
            )
            existing = (getattr(cur, "stdout", "") or "")
            if getattr(cur, "returncode", 1) == 0 and marker in existing:
                continue
            subprocess.run(
                tmux_cmd("set-option", "-sa", opt_name, opt_val),
                capture_output=True,
                timeout=0.5,
            )
        except Exception:
            pass


def is_pane_colorterm_stale(target):
    """Return True if a live tmux pane PID predates COLORTERM=truecolor, False if set, None if unknown."""
    try:
        res = subprocess.run(
            tmux_cmd("display-message", "-p", "-t", target, "#{pane_pid}"),
            capture_output=True,
            text=True,
            timeout=0.5,
        )
        raw_pid = (getattr(res, "stdout", "") or "").strip()
        if getattr(res, "returncode", 1) != 0 or not raw_pid.isdigit():
            return None
        pid_val = int(raw_pid)
        if pid_val <= 0:
            return None
        env_path = f"/proc/{pid_val}/environ"
        with open(env_path, "rb") as fh:
            entries = fh.read().split(b"\x00")
        for entry in entries:
            if entry == b"COLORTERM=truecolor":
                return False
        return True
    except Exception:
        return None


def ensure_tmux_window_size_latest(target):
    """Pin window-size=latest on the tmux target so multi-client viewers are not shrink-clamped."""
    try:
        subprocess.run(
            tmux_cmd("set-option", "-t", target, "window-size", "latest"),
            capture_output=True,
            timeout=0.5,
        )
    except Exception:
        pass


ensure_tmux_truecolor_env(tmux_target)
ensure_tmux_truecolor_overrides(tmux_target)
ensure_tmux_window_size_latest(tmux_target)
if _shutdown_sig[0] != 0:
    try:
        subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=1.5)
    except Exception:
        pass
    restore_tmux_exit_options()
    unlink_fifo_quietly()
    sys.exit(128 + _shutdown_sig[0])
attach_argv = tmux_cmd("attach-session", "-f", "ignore-size", "-t", tmux_target)

pid = os.fork()
if pid == 0:
    try:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
        os.close(_sig_r)
        os.close(_sig_w)
        os.close(master_fd)
        os.close(fifo_fd)
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        os.dup2(slave_fd, 0)
        os.dup2(slave_fd, 1)
        os.dup2(slave_fd, 2)
        if slave_fd > 2:
            os.close(slave_fd)
        os.environ["TERM"] = "xterm-256color"
        os.environ["COLORTERM"] = "truecolor"
        os.environ["CHAOSTERM_MANAGED_PTY"] = "1"
        if sys.platform == "darwin":
            extra_terminfo = [
                p
                for p in (
                    "/opt/homebrew/opt/ncurses/share/terminfo",
                    "/usr/local/opt/ncurses/share/terminfo",
                )
                if os.path.isdir(p)
            ]
            if extra_terminfo:
                cur_tinfo = os.environ.get("TERMINFO_DIRS", "")
                cur_parts = [part for part in cur_tinfo.split(":") if part]
                new_parts = [p for p in extra_terminfo if p not in cur_parts]
                if new_parts:
                    merged = new_parts + cur_parts
                    if "/usr/share/terminfo" not in merged:
                        merged.append("/usr/share/terminfo")
                    os.environ["TERMINFO_DIRS"] = ":".join(merged)
        if cwd and os.path.isdir(cwd):
            os.chdir(cwd)
        os.execvp(attach_argv[0], attach_argv)
    except Exception:
        os._exit(127)

os.close(slave_fd)
_mfl = fcntl.fcntl(master_fd, fcntl.F_GETFL)
fcntl.fcntl(master_fd, fcntl.F_SETFL, _mfl | os.O_NONBLOCK)
stop_event = threading.Event()
attached_ready = threading.Event()

_HANDSHAKE_TERM_QUERIES = (
    (b"\x1b[c", b"\x1b[?64;1;2;6;9;15;18;21;22c"),
    (b"\x1b[>c", b"\x1b[>41;388;0c"),
    (b"\x1b[>q", b"\x1bP>|XTerm(388)\x1b\\"),
)


def _reply_handshake_term_queries(fd, handshake_buf, replied_queries, pending_writes):
    queued = {entry[0] for entry in pending_writes}
    for needle, reply in _HANDSHAKE_TERM_QUERIES:
        if needle not in replied_queries and needle not in queued and needle in handshake_buf:
            pending_writes.append([needle, bytearray(reply), len(reply)])
            queued.add(needle)
    wrote_any = False
    while pending_writes:
        needle, remaining, _orig_len = pending_writes[0]
        try:
            n = os.write(fd, remaining)
        except BlockingIOError:
            break
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                break
            if exc.errno == errno.EINTR:
                continue
            pending_writes.clear()
            break
        if n <= 0:
            break
        wrote_any = True
        del remaining[:n]
        if not remaining:
            pending_writes.pop(0)
            replied_queries.add(needle)
    return wrote_any


def _should_break_handshake_idle(handshake_buf, seq_2004h, seq_2004l, last_rx_at, now_m):
    if not handshake_buf:
        return False
    # Only short-circuit immediately when ?2004h is the most recent bracketed-paste mode seen;
    # a lone ?2004l during tty reset must wait for the quiet settle window in case ?2004h follows.
    if handshake_buf.rfind(seq_2004h) > handshake_buf.rfind(seq_2004l):
        return True
    if last_rx_at is not None and (now_m - last_rx_at) >= 0.250:
        return True
    return False


handshake_buf = bytearray()
hs_deadline = time.monotonic() + 1.000
last_rx_at = None
replied_queries = set()
pending_writes = []
seq_2004h = bytes([27]) + b"[?2004h"
seq_2004l = bytes([27]) + b"[?2004l"
seq_1049h = bytes([27]) + b"[?1049h"
seq_1002h = bytes([27]) + b"[?1002h"
seq_1006h = bytes([27]) + b"[?1006h"
seq_1h = bytes([27]) + b"[?1h"
seq_25l = bytes([27]) + b"[?25l"
while True:
    now_hs = time.monotonic()
    rem_hs = hs_deadline - now_hs
    if rem_hs <= 0:
        break
    wait_slice = min(rem_hs, 0.050 if handshake_buf else rem_hs)
    w_fds = [master_fd] if pending_writes else []
    try:
        r_hs, w_hs, _ = select.select([master_fd], w_fds, [], wait_slice)
    except Exception:
        break
    if w_hs and pending_writes:
        if _reply_handshake_term_queries(master_fd, handshake_buf, replied_queries, pending_writes):
            last_rx_at = time.monotonic()
    if not r_hs:
        if not pending_writes and _should_break_handshake_idle(
            handshake_buf, seq_2004h, seq_2004l, last_rx_at, time.monotonic()
        ):
            break
        continue
    try:
        c_hs = os.read(master_fd, 32768)
        if not c_hs:
            break
        handshake_buf.extend(c_hs)
        last_rx_at = time.monotonic()
        _reply_handshake_term_queries(master_fd, handshake_buf, replied_queries, pending_writes)
        attached_ready.set()
        if not pending_writes and handshake_buf.rfind(seq_2004h) > handshake_buf.rfind(seq_2004l):
            break
    except BlockingIOError:
        continue
    except OSError:
        break

if pending_writes and len(pending_writes[0]) >= 3 and len(pending_writes[0][1]) < pending_writes[0][2]:
    in_flight = [pending_writes[0]]
    drain_deadline = time.monotonic() + 0.100
    while in_flight:
        rem_drain = drain_deadline - time.monotonic()
        if rem_drain <= 0:
            break
        try:
            _, w_dr, _ = select.select([], [master_fd], [], min(rem_drain, 0.025))
        except Exception:
            break
        if w_dr:
            _reply_handshake_term_queries(master_fd, b"", replied_queries, in_flight)

idx_bp_on = handshake_buf.rfind(seq_2004h)
idx_bp_off = handshake_buf.rfind(seq_2004l)
default_bp_cmds = (
    "agy",
    "agy-cli",
    "antigravity",
    "antigravity-cli",
    "claude",
    "claude-code",
    "codex",
    "codex-cli",
    "grok",
    "grok-cli",
    "grok-build",
    "copilot",
    "gh-copilot",
    "github-copilot",
    "opencode",
    "opencode-ai",
    "cursor",
    "cursor-agent",
    "node",
    "nodejs",
    "bash",
    "zsh",
    "fish",
)

_SEMVER_BIN_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][a-z0-9._-]+)?$")


def _matches_default_bp_cmd(cmd_name):
    norm = os.path.basename((cmd_name or "").strip()).lstrip("-").lower()
    if not norm:
        return False
    if "language-server" in norm or norm.startswith("copilot-languag"):
        return False
    if norm in default_bp_cmds:
        return True
    if _SEMVER_BIN_RE.fullmatch(norm):
        return True
    for tok in ("agy", "antigravity", "claude", "codex", "grok", "copilot", "gh-copilot", "opencode", "cursor", "node"):
        if norm.startswith((tok + "-", tok + "_", tok + " ")):
            return True
    return False


if idx_bp_on > idx_bp_off:
    bp_on = True
elif _matches_default_bp_cmd(pane_cmd_name):
    bp_on = True
else:
    bp_on = False

mode_parts = []
if alt_on:
    mode_parts.append(seq_1049h)
if mouse_any_on:
    mode_parts.append(seq_1002h)
if mouse_sgr_on:
    mode_parts.append(seq_1006h)
if decckm_on:
    mode_parts.append(seq_1h)
if bp_on:
    mode_parts.append(seq_2004h)
if cursor_hidden:
    mode_parts.append(seq_25l)
mode_prefix = b"".join(mode_parts)

sync_reset = bytes([27, 92, 27]) + b"[0m"
if len(mode_prefix) + len(raw_history) > MAX_BOOTSTRAP_BYTES:
    budget = max(0, MAX_BOOTSTRAP_BYTES - len(mode_prefix) - len(sync_reset))
    tail_hist = raw_history[len(raw_history) - budget :] if budget > 0 else b""
    u_idx = 0
    while u_idx < len(tail_hist) and (tail_hist[u_idx] & 0xC0) == 0x80:
        u_idx += 1
    initial_bytes = mode_prefix + sync_reset + tail_hist[u_idx:]
else:
    initial_bytes = mode_prefix + raw_history

bootstrap_hdr = bytes([0]) + b"CHAOST" + bytes([0]) + struct.pack(">I", len(initial_bytes))
write_all(1, bootstrap_hdr)
if initial_bytes:
    write_all(1, initial_bytes)

MAX_QUEUED_INPUT_BYTES = 1048576
PTY_WRITE_SLICE_BYTES = 2048
ICANON_VEOF_FLUSH_BYTES = 3072
input_cond = threading.Condition()
input_deque = collections.deque()
queued_input_bytes = [0]
abort_gen = [0]


def clear_pending_paste():
    with input_cond:
        input_deque.clear()
        queued_input_bytes[0] = 0
        abort_gen[0] += 1
        input_cond.notify_all()


def enqueue_pty_input(payload, clear_before=False):
    if not payload and not clear_before:
        return
    ctrl_c = bytes([3])
    if clear_before or (ctrl_c in payload):
        tail = payload[payload.rfind(ctrl_c) :] if (ctrl_c in payload) else payload
        with input_cond:
            input_deque.clear()
            queued_input_bytes[0] = len(tail)
            abort_gen[0] += 1
            if tail:
                input_deque.append(tail)
            input_cond.notify_all()
        return
    with input_cond:
        wait_deadline = time.monotonic() + 0.25
        while (
            not stop_event.is_set()
            and queued_input_bytes[0] + len(payload) > MAX_QUEUED_INPUT_BYTES
            and queued_input_bytes[0] > 0
        ):
            rem = wait_deadline - time.monotonic()
            if rem <= 0:
                break
            input_cond.wait(timeout=min(0.02, rem))
        while input_deque and queued_input_bytes[0] + len(payload) > MAX_QUEUED_INPUT_BYTES:
            old = input_deque.popleft()
            queued_input_bytes[0] = max(0, queued_input_bytes[0] - len(old))
        input_deque.append(payload)
        queued_input_bytes[0] += len(payload)
        input_cond.notify_all()


def write_nonblocking_slice(fd, slice_bytes, expected_gen):
    view = memoryview(slice_bytes)
    sent = 0
    stall_deadline = time.monotonic() + 5.0
    while sent < len(view) and not stop_event.is_set():
        if abort_gen[0] != expected_gen:
            return sent, True
        try:
            n = os.write(fd, view[sent:])
            if n > 0:
                sent += n
                stall_deadline = time.monotonic() + 5.0
                continue
        except BlockingIOError:
            pass
        except OSError as e:
            if e.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise
        if time.monotonic() >= stall_deadline:
            return sent, True
        try:
            select.select([], [fd], [], 0.05)
        except Exception:
            break
    return sent, (abort_gen[0] != expected_gen)


def pty_input_flusher():
    canon_line_len = 0
    use_direct_send_keys_fallback = False
    while not stop_event.is_set():
        try:
            with input_cond:
                while not input_deque and not stop_event.is_set():
                    input_cond.wait(timeout=1.5)
                if stop_event.is_set() and not input_deque:
                    break
                if not input_deque:
                    continue
                chunk = input_deque.popleft()
                queued_input_bytes[0] = max(0, queued_input_bytes[0] - len(chunk))
                my_gen = abort_gen[0]
                input_cond.notify_all()
            attached_ready.wait(timeout=1.5)
            prepare_active_pane_for_mobile_input(
                preserve_copy_mode=_is_non_exiting_copy_mode_scroll_input(chunk)
            )
            if use_direct_send_keys_fallback:
                fallback_tmux_send_keys_bytes(chunk)
                continue
            pos = 0
            total_len = len(chunk)
            while pos < total_len and not stop_event.is_set():
                if abort_gen[0] != my_gen:
                    canon_line_len = 0
                    break
                rem_queued = queued_input_bytes[0] + (total_len - pos)
                icanon = False
                icrnl = True
                veof_val = 4
                try:
                    tattr = termios.tcgetattr(master_fd)
                    iflag = tattr[0]
                    lflag = tattr[3]
                    cc = tattr[6]
                    icanon = (lflag & termios.ICANON) != 0
                    icrnl = (iflag & termios.ICRNL) != 0
                    if len(cc) > termios.VEOF:
                        v = cc[termios.VEOF]
                        veof_val = v[0] if isinstance(v, (bytes, bytearray)) else int(v)
                        if veof_val in (0, 255):
                            veof_val = 0
                except Exception:
                    icanon = False
                if not icanon:
                    canon_line_len = 0
                    end = min(total_len, pos + PTY_WRITE_SLICE_BYTES)
                    sub = chunk[pos:end]
                    sent, aborted = write_nonblocking_slice(master_fd, sub, my_gen)
                    pos += sent
                    if aborted:
                        canon_line_len = 0
                        break
                else:
                    if canon_line_len >= ICANON_VEOF_FLUSH_BYTES and veof_val:
                        _, aborted = write_nonblocking_slice(master_fd, bytes([veof_val]), my_gen)
                        canon_line_len = 0
                        if aborted:
                            break
                        time.sleep(0.002)
                        continue
                    max_end = min(total_len, pos + PTY_WRITE_SLICE_BYTES)
                    sim_len = canon_line_len
                    idx = pos
                    while idx < max_end:
                        b = chunk[idx]
                        if b == 10 or (icrnl and b == 13) or (veof_val and b == veof_val):
                            sim_len = 0
                            idx += 1
                        else:
                            if sim_len >= ICANON_VEOF_FLUSH_BYTES:
                                break
                            sim_len += 1
                            idx += 1
                    sub = chunk[pos:idx]
                    sent, aborted = write_nonblocking_slice(master_fd, sub, my_gen)
                    for b in sub[:sent]:
                        if b == 10 or (icrnl and b == 13) or (veof_val and b == veof_val):
                            canon_line_len = 0
                        else:
                            canon_line_len += 1
                    pos += sent
                    if aborted:
                        canon_line_len = 0
                        break
                    if canon_line_len >= ICANON_VEOF_FLUSH_BYTES and veof_val:
                        _, aborted = write_nonblocking_slice(master_fd, bytes([veof_val]), my_gen)
                        canon_line_len = 0
                        if aborted:
                            break
                        time.sleep(0.002)
                if rem_queued > 4096 and not stop_event.is_set():
                    time.sleep(0.0015)
        except OSError as io_err:
            canon_line_len = 0
            if io_err.errno in (errno.EIO, errno.EBADF, errno.EPIPE):
                use_direct_send_keys_fallback = True
                rem_slice = chunk[pos:] if ("chunk" in locals() and "pos" in locals()) else b""
                if rem_slice:
                    fallback_tmux_send_keys_bytes(rem_slice)
            else:
                time.sleep(0.01)
        except Exception:
            canon_line_len = 0
            time.sleep(0.01)


def dead_pane_watchdog():
    time.sleep(0.015)
    while not stop_event.is_set():
        if stop_event.is_set():
            break
        try:
            if check_and_reap_dead_pane():
                break
        except Exception:
            pass
        time.sleep(0.04)


# Hold the FIFO writer open before the watchdog can reap a dead pane, otherwise
# close_fifo_writer_hold() can race ahead of the reader open under CI load.
_fifo_writer_hold_box = [open_fifo_verified(fifo_path, os.O_WRONLY | os.O_NONBLOCK, uid)]
_fifo_hold_lock = threading.Lock()


def close_fifo_writer_hold():
    with _fifo_hold_lock:
        wfd = _fifo_writer_hold_box[0]
        if wfd is not None:
            _fifo_writer_hold_box[0] = None
            try:
                os.close(wfd)
            except OSError:
                pass


threading.Thread(target=dead_pane_watchdog, daemon=True).start()


def drain_tmux_screen_diffs():
    try:
        while True:
            try:
                r_ready, _, _ = select.select([master_fd], [], [], 0.5)
            except Exception:
                break
            if not r_ready:
                if stop_event.is_set():
                    break
                continue
            try:
                chunk = os.read(master_fd, 16384)
            except BlockingIOError:
                continue
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                if e.errno in (errno.EIO, errno.EBADF):
                    break
                raise
            if not chunk:
                break
            if not attached_ready.is_set():
                attached_ready.set()
    except Exception:
        pass
    finally:
        attached_ready.set()
        stop_event.set()
        with input_cond:
            input_cond.notify_all()
        try:
            close_fifo_writer_hold()
        except Exception:
            pass


def fifo_to_stdout():
    try:
        while True:
            try:
                chunk = os.read(fifo_fd, 16384)
            except InterruptedError:
                continue
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                break
            if not chunk:
                break
            write_all(1, chunk)
    except Exception:
        pass


def terminate_attach_client():
    for sig, wait_s in ((signal.SIGHUP, 0.10), (signal.SIGTERM, 0.12), (signal.SIGKILL, 0.05)):
        with _terminate_lock:
            try:
                res_pid, _ = os.waitpid(pid, os.WNOHANG)
                if res_pid == pid:
                    return
            except ChildProcessError:
                return
            try:
                os.killpg(pid, sig)
            except ProcessLookupError:
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    return
                except Exception:
                    pass
            except Exception:
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    return
                except Exception:
                    pass
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            with _terminate_lock:
                try:
                    res_pid, _ = os.waitpid(pid, os.WNOHANG)
                    if res_pid == pid:
                        return
                except ChildProcessError:
                    return
            time.sleep(0.02)


def _perform_shutdown_cleanup():
    abort_gen[0] += 1
    stop_event.set()
    with input_cond:
        input_cond.notify_all()
    try:
        subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=1.5)
    except Exception:
        pass
    restore_tmux_exit_options()
    terminate_attach_client()
    unlink_fifo_quietly()


def send_pane_signal(sig_num):
    if sig_num == 2:
        enqueue_pty_input(bytes([3]), clear_before=True)
        return
    if sig_num == 3:
        enqueue_pty_input(bytes([28]), clear_before=True)
        return
    if sig_num == getattr(signal, "SIGTSTP", 20):
        enqueue_pty_input(bytes([26]), clear_before=False)
        return
    if sig_num in (9, 15):
        clear_pending_paste()
    info = subprocess.run(
        tmux_cmd("display-message", "-p", "-t", pane_target, "#{pane_pid}"),
        capture_output=True,
        text=True,
    )
    if info.returncode == 0 and info.stdout.strip().isdigit():
        pane_pid = int(info.stdout.strip())
        try:
            os.killpg(pane_pid, sig_num)
        except Exception:
            try:
                os.kill(pane_pid, sig_num)
            except Exception:
                pass


def count_external_clients():
    res = subprocess.run(
        tmux_cmd("list-clients", "-t", tmux_target, "-F", "#{client_tty}"),
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return -1
    ext = 0
    for ln in res.stdout.splitlines():
        t = ln.strip()
        if t and t != client_tty:
            ext += 1
    return ext


def external_gui_watchdog():
    if session_kind not in ("desk", "headed"):
        return
    # For mobile-spawned `headed` sessions, require a desktop GUI terminal client to remain
    # continuously attached for >= 8 polls (>= 2.0s) before latching `observed_external`.
    # Under `systemd --user` (locked screen, remote INTERNET_E2EE, or unavailable Wayland/X11),
    # a probed GUI launcher (`gnome-terminal`, `kitty`, `alacritty`, `xterm`) may briefly attach
    # `tmux attach-session` onto a transient PTY and exit during window initialization (< 2.0s);
    # resetting `ext_streak` preserves the newly spawned mobile session instead of killing it.
    MIN_HEADED_STABLE_POLLS = 8
    init_ext = count_external_clients()
    ext_streak = 1 if init_ext > 0 else 0
    observed_external = (session_kind == "desk" and init_ext > 0)
    zero_streak = 0
    while not stop_event.wait(0.25):
        ext = count_external_clients()
        if ext < 0:
            break
        if ext > 0:
            ext_streak += 1
            zero_streak = 0
            if session_kind == "desk" or ext_streak >= MIN_HEADED_STABLE_POLLS:
                observed_external = True
        else:
            ext_streak = 0
            zero_streak += 1
            if observed_external or (session_kind == "desk" and zero_streak >= 4):
                try:
                    check_and_reap_dead_pane(kill_when_dead=False)
                except Exception:
                    pass
                try:
                    subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=1.5)
                except Exception:
                    pass
                restore_tmux_exit_options()
                try:
                    subprocess.run(tmux_cmd("kill-session", "-t", tmux_target), capture_output=True, timeout=1.0)
                except Exception:
                    pass
                terminate_attach_client()
                break


def stdin_to_pty():
    cur_cols, cur_rows = init_pty_cols, init_pty_rows
    ignore_size_active = True
    last_live_check_ts = 0.0
    last_fr = 0.0
    try:
        while not stop_event.is_set():
            hdr = read_exact(0, 5)
            if hdr is None:
                terminate_attach_client()
                break
            op, length = struct.unpack(">BI", hdr)
            if length > 1048576:
                terminate_attach_client()
                break
            payload = read_exact(0, length) if length > 0 else b""
            if payload is None:
                terminate_attach_client()
                break
            if op == 1:
                if payload:
                    enqueue_pty_input(payload)
            elif op == 2 and len(payload) == 4:
                attached_ready.wait(timeout=1.5)
                new_cols, new_rows = struct.unpack(">HH", payload)
                r_cols, r_rows = min(1000, max(1, new_cols)), min(500, max(1, new_rows))
                size_changed = r_cols != cur_cols or r_rows != cur_rows
                need_apply = size_changed
                now_ts = time.monotonic()
                if not need_apply and now_ts - last_live_check_ts > 0.75:
                    last_live_check_ts = now_ts
                    if ignore_size_active:
                        need_apply = True
                    else:
                        tw, th = query_tmux_window_size()
                        if (tw is not None and tw != r_cols) or (th is not None and th != r_rows):
                            need_apply = True
                if need_apply:
                    cur_cols, cur_rows = r_cols, r_rows
                    ws = struct.pack("HHHH", r_rows, r_cols, 0, 0)
                    fcntl.ioctl(master_fd, termios.TIOCSWINSZ, ws)
                    try:
                        subprocess.run(
                            tmux_cmd("set-option", "-t", tmux_target, "window-size", "latest"),
                            capture_output=True,
                            timeout=1.0,
                        )
                    except (subprocess.TimeoutExpired, OSError):
                        pass
                    if ignore_size_active:
                        if client_tty:
                            try:
                                rc_res = subprocess.run(
                                    tmux_cmd("refresh-client", "-t", client_tty, "-C", f"{r_cols}x{r_rows}", "-f", "!ignore-size"),
                                    capture_output=True,
                                    timeout=1.5,
                                )
                                if rc_res.returncode == 0:
                                    ignore_size_active = False
                            except (subprocess.TimeoutExpired, OSError):
                                pass
                        else:
                            try:
                                rc_res = subprocess.run(
                                    tmux_cmd("resize-window", "-t", tmux_target, "-x", str(r_cols), "-y", str(r_rows)),
                                    capture_output=True,
                                    timeout=1.5,
                                )
                                if rc_res.returncode == 0:
                                    ignore_size_active = False
                            except (subprocess.TimeoutExpired, OSError):
                                pass
                    if size_changed:
                        tw_after, th_after = query_tmux_window_size()
                        if (tw_after is not None and tw_after != r_cols) or (th_after is not None and th_after != r_rows):
                            try:
                                subprocess.run(
                                    tmux_cmd("resize-window", "-t", tmux_target, "-x", str(r_cols), "-y", str(r_rows)),
                                    capture_output=True,
                                    timeout=1.5,
                                )
                            except (subprocess.TimeoutExpired, OSError):
                                pass
                    try:
                        os.kill(pid, signal.SIGWINCH)
                    except Exception:
                        pass
                    time.sleep(0.025)
                    last_live_check_ts = time.monotonic()
            elif op == 6:
                attached_ready.wait(timeout=1.5)
                if len(payload) == 4:
                    nc, nr = struct.unpack(">HH", payload); rc, rr = min(1000, max(1, nc)), min(500, max(1, nr))
                    if rc != cur_cols or rr != cur_rows: cur_cols, cur_rows = rc, rr; fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rr, rc, 0, 0))
                if time.monotonic() - last_fr >= 0.150:
                    last_fr = time.monotonic()
                    try:
                        subprocess.run(tmux_cmd("set-option", "-t", tmux_target, "window-size", "latest"), capture_output=True, timeout=1.0)
                    except (subprocess.TimeoutExpired, OSError):
                        pass
                    if client_tty:
                        try:
                            rc_res = subprocess.run(tmux_cmd("refresh-client", "-t", client_tty, "-C", f"{cur_cols}x{cur_rows}", "-f", "!ignore-size"), capture_output=True, timeout=1.5)
                            if rc_res.returncode == 0:
                                ignore_size_active = False
                            else:
                                subprocess.run(tmux_cmd("refresh-client", "-t", client_tty), capture_output=True, timeout=1.5)
                        except (subprocess.TimeoutExpired, OSError):
                            pass
                    tw_fr, th_fr = query_tmux_window_size()
                    if (tw_fr is not None and tw_fr != cur_cols) or (th_fr is not None and th_fr != cur_rows):
                        try:
                            subprocess.run(tmux_cmd("resize-window", "-t", tmux_target, "-x", str(cur_cols), "-y", str(cur_rows)), capture_output=True, timeout=1.5)
                        except (subprocess.TimeoutExpired, OSError):
                            pass
                    try: os.kill(pid, signal.SIGWINCH)
                    except Exception: pass
                    time.sleep(0.025); last_live_check_ts = time.monotonic()
            elif op == 5 and len(payload) == 0:
                attached_ready.wait(timeout=1.5)
                if not ignore_size_active and client_tty:
                    try:
                        rc_res = subprocess.run(
                            tmux_cmd("refresh-client", "-t", client_tty, "-f", "ignore-size"),
                            capture_output=True,
                            timeout=1.5,
                        )
                        if rc_res.returncode == 0:
                            ignore_size_active = True
                    except (subprocess.TimeoutExpired, OSError):
                        pass
            elif op == 3 and len(payload) == 1:
                send_pane_signal(payload[0])
            elif op == 4:
                clear_pending_paste()
                terminate_attach_client()
                break
    except Exception:
        terminate_attach_client()
    finally:
        stop_event.set()
        with input_cond:
            input_cond.notify_all()


t_drain = threading.Thread(target=drain_tmux_screen_diffs, daemon=True)
t_fifo = threading.Thread(target=fifo_to_stdout, daemon=True)
t_flush = threading.Thread(target=pty_input_flusher, daemon=True)
t_in = threading.Thread(target=stdin_to_pty, daemon=True)
t_watch = threading.Thread(target=external_gui_watchdog, daemon=True)
t_drain.start()
t_fifo.start()
t_flush.start()
t_in.start()
t_watch.start()

exit_code = 0
signaled_term = 0
reaped = False
while not reaped:
    if _shutdown_sig[0] != 0 and signaled_term == 0:
        signaled_term = _shutdown_sig[0]
        _perform_shutdown_cleanup()
        exit_code = 128 + signaled_term
        break
    try:
        with _terminate_lock:
            res_pid, status = os.waitpid(pid, os.WNOHANG)
        if res_pid == pid:
            if os.WIFEXITED(status):
                exit_code = os.WEXITSTATUS(status)
            elif os.WIFSIGNALED(status):
                exit_code = 128 + os.WTERMSIG(status)
            reaped = True
            break
    except ChildProcessError:
        if _shutdown_sig[0] != 0:
            signaled_term = _shutdown_sig[0]
            _perform_shutdown_cleanup()
            exit_code = 128 + signaled_term
        else:
            exit_code = 0
        reaped = True
        break
    try:
        r_sig, _, _ = select.select([_sig_r], [], [], 0.05)
        if r_sig:
            try:
                os.read(_sig_r, 64)
            except OSError:
                pass
    except InterruptedError:
        continue
    except OSError:
        continue

stop_event.set()
with input_cond:
    input_cond.notify_all()
if signaled_term == 0:
    if captured_exit_code[0] is None:
        try:
            check_and_reap_dead_pane(kill_when_dead=False)
        except Exception:
            pass
    if captured_exit_code[0] is not None:
        exit_code = captured_exit_code[0]
    try:
        subprocess.run(tmux_cmd("pipe-pane", "-t", pane_target), capture_output=True, timeout=2.0)
    except Exception:
        pass
close_fifo_writer_hold()
restore_tmux_exit_options()
t_fifo.join(timeout=1.5)
for fd in (fifo_fd, master_fd, _sig_r, _sig_w):
    try:
        os.close(fd)
    except OSError:
        pass
unlink_fifo_quietly()
sys.exit(exit_code)
