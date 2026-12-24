#!/usr/bin/env python3
import collections
import ctypes
import errno
import fcntl
import os
import pty
import select
import signal
import struct
import sys
import termios
import threading
import time

cols = max(1, int(sys.argv[1]))
rows = max(1, int(sys.argv[2]))
cwd = sys.argv[3]
cmd_argv = sys.argv[4:]

_sig_r, _sig_w = os.pipe()
os.set_blocking(_sig_r, False)
os.set_blocking(_sig_w, False)
_SIG_WAKE_BYTE = b"x"
_term_sig = [0]
reap_lock = threading.Lock()
reaped_status = [None]


def _handle_bridge_term(signum, frame):
    if _term_sig[0] == 0:
        _term_sig[0] = signum
    try:
        os.write(_sig_w, _SIG_WAKE_BYTE)
    except OSError:
        pass


signal.signal(signal.SIGTERM, _handle_bridge_term)
signal.signal(signal.SIGHUP, _handle_bridge_term)

master_fd, slave_fd = pty.openpty()
winsz = struct.pack("HHHH", rows, cols, 0, 0)
fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsz)

if _term_sig[0] != 0:
    for fd in (master_fd, slave_fd, _sig_r, _sig_w):
        try:
            os.close(fd)
        except OSError:
            pass
    sys.exit(128 + _term_sig[0])

pid = os.fork()
if pid == 0:
    try:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
        os.close(_sig_r)
        os.close(_sig_w)
        os.close(master_fd)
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
        if os.environ.get("CHAOSTERM_ENFORCE_NNP") == "1" and sys.platform.startswith("linux"):
            _libc = ctypes.CDLL(None, use_errno=True)
            if _libc.prctl(38, 1, 0, 0, 0) != 0:
                raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")
        if cwd and os.path.isdir(cwd):
            os.chdir(cwd)
        os.execvp(cmd_argv[0], cmd_argv)
    except Exception as exc:
        try:
            os.write(2, f"chaosterm pty exec error: {exc}".encode("utf-8") + bytes([13, 10]))
        except Exception:
            pass
        os._exit(127)

os.close(slave_fd)
_mfl = fcntl.fcntl(master_fd, fcntl.F_GETFL)
fcntl.fcntl(master_fd, fcntl.F_SETFL, _mfl | os.O_NONBLOCK)
stop_event = threading.Event()

_in_stop_r, _in_stop_w = os.pipe()
os.set_blocking(_in_stop_r, False)
os.set_blocking(_in_stop_w, False)

MAX_QUEUED_INPUT_BYTES = 1048576
PTY_WRITE_SLICE_BYTES = 2048
ICANON_VEOF_FLUSH_BYTES = 3072
input_cond = threading.Condition()
input_deque = collections.deque()
queued_input_bytes = [0]
abort_gen = [0]


def read_exact(fd, count):
    buf = bytearray()
    while len(buf) < count:
        if stop_event.is_set():
            return None
        try:
            ready, _, _ = select.select([fd, _in_stop_r], [], [], 0.5)
        except InterruptedError:
            continue
        except OSError:
            return None
        if _in_stop_r in ready or stop_event.is_set():
            return None
        if fd not in ready:
            continue
        try:
            chunk = os.read(fd, count - len(buf))
        except InterruptedError:
            continue
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def write_all(fd, data):
    view = memoryview(data)
    sent = 0
    while sent < len(view):
        n = os.write(fd, view[sent:])
        if n <= 0:
            raise OSError("short write")
        sent += n


def _try_reap_locked():
    if reaped_status[0] is not None:
        return True
    try:
        res_pid, status = os.waitpid(pid, os.WNOHANG)
        if res_pid == pid:
            reaped_status[0] = status
            return True
    except ChildProcessError:
        return True
    return False


def _wake_main_loop():
    try:
        os.write(_sig_w, _SIG_WAKE_BYTE)
    except OSError:
        pass


def terminate_child_group():
    for sig, wait_s in ((signal.SIGHUP, 0.12), (signal.SIGTERM, 0.15), (signal.SIGKILL, 0.05)):
        with reap_lock:
            if _try_reap_locked():
                return
            try:
                os.killpg(pid, sig)
            except ProcessLookupError:
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    return
                except Exception:
                    return
            except Exception:
                try:
                    os.kill(pid, sig)
                except Exception:
                    return
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            with reap_lock:
                if _try_reap_locked():
                    return
            time.sleep(0.02)


def send_pty_signal(sig_num):
    target_pgid = pid
    try:
        fg = os.tcgetpgrp(master_fd)
        if fg > 0:
            target_pgid = fg
    except Exception:
        pass
    try:
        os.killpg(target_pgid, sig_num)
    except Exception:
        try:
            os.kill(pid, sig_num)
        except Exception:
            pass


def clear_pending_paste():
    with input_cond:
        input_deque.clear()
        queued_input_bytes[0] = 0
        abort_gen[0] += 1
        input_cond.notify_all()


def enqueue_pty_input(payload):
    if not payload:
        return
    ctrl_c = bytes([3])
    if ctrl_c in payload:
        idx = payload.rfind(ctrl_c)
        tail = payload[idx:]
        with input_cond:
            input_deque.clear()
            queued_input_bytes[0] = len(tail)
            abort_gen[0] += 1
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


def write_nonblocking_slice(fd, slice_bytes, expected_gen, is_isig_ctrl_c=False):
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
        if is_isig_ctrl_c and sent == 0:
            send_pty_signal(signal.SIGINT)
            return len(view), False
        if time.monotonic() >= stall_deadline:
            return sent, True
        try:
            select.select([], [fd], [], 0.05)
        except Exception:
            break
    return sent, (abort_gen[0] != expected_gen)


def pty_input_flusher():
    canon_line_len = 0
    ctrl_c = bytes([3])
    try:
        while not stop_event.is_set():
            with input_cond:
                while not input_deque and not stop_event.is_set():
                    input_cond.wait(timeout=0.5)
                if stop_event.is_set() and not input_deque:
                    break
                if not input_deque:
                    continue
                chunk = input_deque.popleft()
                queued_input_bytes[0] = max(0, queued_input_bytes[0] - len(chunk))
                my_gen = abort_gen[0]
                input_cond.notify_all()
            pos = 0
            total_len = len(chunk)
            while pos < total_len and not stop_event.is_set():
                if abort_gen[0] != my_gen:
                    canon_line_len = 0
                    break
                rem_queued = queued_input_bytes[0] + (total_len - pos)
                icanon = False
                isig = False
                icrnl = True
                veof_val = 4
                try:
                    tattr = termios.tcgetattr(master_fd)
                    iflag = tattr[0]
                    lflag = tattr[3]
                    cc = tattr[6]
                    icanon = (lflag & termios.ICANON) != 0
                    isig = (lflag & termios.ISIG) != 0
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
                    sent, aborted = write_nonblocking_slice(
                        master_fd, sub, my_gen, is_isig_ctrl_c=(isig and sub == ctrl_c)
                    )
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
                    sent, aborted = write_nonblocking_slice(
                        master_fd, sub, my_gen, is_isig_ctrl_c=(isig and sub == ctrl_c)
                    )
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
    except Exception:
        pass


def pty_to_stdout():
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
            write_all(1, chunk)
    except Exception:
        pass
    finally:
        stop_event.set()
        _wake_main_loop()
        with input_cond:
            input_cond.notify_all()


def stdin_to_pty():
    cur_cols, cur_rows = cols, rows
    last_fr = 0.0
    try:
        while not stop_event.is_set():
            hdr = read_exact(0, 5)
            if hdr is None:
                if not stop_event.is_set():
                    terminate_child_group()
                break
            op, length = struct.unpack(">BI", hdr)
            if length > 1048576:
                terminate_child_group()
                break
            payload = read_exact(0, length) if length > 0 else b""
            if payload is None:
                if not stop_event.is_set():
                    terminate_child_group()
                break
            if op == 1:
                if payload:
                    enqueue_pty_input(payload)
            elif op == 2 and len(payload) == 4:
                new_cols, new_rows = struct.unpack(">HH", payload)
                r_cols, r_rows = max(1, new_cols), max(1, new_rows)
                if r_cols != cur_cols or r_rows != cur_rows:
                    cur_cols, cur_rows = r_cols, r_rows
                    ws = struct.pack("HHHH", r_rows, r_cols, 0, 0)
                    fcntl.ioctl(master_fd, termios.TIOCSWINSZ, ws)
                    try:
                        os.kill(pid, signal.SIGWINCH)
                    except Exception:
                        pass
                    time.sleep(0.015)
            elif op == 6:
                if len(payload) == 4:
                    nc, nr = struct.unpack(">HH", payload); rc, rr = max(1, nc), max(1, nr)
                    if rc != cur_cols or rr != cur_rows: cur_cols, cur_rows = rc, rr; fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rr, rc, 0, 0))
                if time.monotonic() - last_fr >= 0.150:
                    last_fr = time.monotonic()
                    try: os.kill(pid, signal.SIGWINCH)
                    except Exception: pass
                    time.sleep(0.015)
            elif op == 3 and len(payload) == 1:
                if payload[0] in (2, 3, 9, 15):
                    clear_pending_paste()
                send_pty_signal(payload[0])
            elif op == 4:
                clear_pending_paste()
                terminate_child_group()
                break
    except Exception:
        terminate_child_group()
    finally:
        stop_event.set()
        with input_cond:
            input_cond.notify_all()


t_out = threading.Thread(target=pty_to_stdout, daemon=True)
t_flush = threading.Thread(target=pty_input_flusher, daemon=True)
t_in = threading.Thread(target=stdin_to_pty, daemon=True)
t_out.start()
t_flush.start()
t_in.start()

def _decode_wait_status(status):
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 0


exit_code = 0
term_sig = 0
while True:
    if _term_sig[0] != 0 and term_sig == 0:
        term_sig = _term_sig[0]
        abort_gen[0] += 1
        stop_event.set()
        try:
            os.write(_in_stop_w, _SIG_WAKE_BYTE)
        except OSError:
            pass
        with input_cond:
            input_cond.notify_all()
        terminate_child_group()
        exit_code = 128 + term_sig
        break
    with reap_lock:
        reaped = _try_reap_locked()
        saved_status = reaped_status[0]
    if reaped:
        if _term_sig[0] != 0:
            term_sig = _term_sig[0]
            exit_code = 128 + term_sig
        elif saved_status is not None:
            exit_code = _decode_wait_status(saved_status)
        else:
            exit_code = 0
        break
    if stop_event.is_set():
        grace_deadline = time.monotonic() + 0.08
        reaped_grace = False
        while True:
            with reap_lock:
                reaped_grace = _try_reap_locked()
            if reaped_grace or _term_sig[0] != 0 or time.monotonic() >= grace_deadline:
                break
            time.sleep(0.005)
        if not reaped_grace:
            terminate_child_group()
        with reap_lock:
            saved_status = reaped_status[0]
        if _term_sig[0] != 0:
            exit_code = 128 + _term_sig[0]
        elif saved_status is not None:
            exit_code = _decode_wait_status(saved_status)
        else:
            exit_code = 0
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
try:
    os.write(_in_stop_w, _SIG_WAKE_BYTE)
except OSError:
    pass
with input_cond:
    input_cond.notify_all()
t_out.join(timeout=1.0)
t_in.join(timeout=1.0)
t_flush.join(timeout=1.0)
for fd in (master_fd, _sig_r, _sig_w, _in_stop_r, _in_stop_w):
    try:
        os.close(fd)
    except OSError:
        pass
sys.exit(exit_code)
