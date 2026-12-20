#!/usr/bin/env python3
"""Zero-dependency POSIX desktop terminal attach client for DesktopConsoleMirrorServer (CHAOSDM1)."""

import errno
import fcntl
import os
import select
import signal
import socket
import stat
import struct
import sys
import termios
import time
import tty

OP_DATA = 0x01
OP_RESIZE = 0x02
OP_EXIT = 0x03
OP_PING = 0x04
OP_PONG = 0x05
OP_WINDOW_CLOSED = 0x06

MAX_PAYLOAD = 1_048_576
MAX_TOKEN_FILE_BYTES = 256
CONNECT_HANDSHAKE_TIMEOUT_S = 5.0
WRITE_TIMEOUT_S = 2.0


def clamp(val, lo, hi):
    return lo if val < lo else (hi if val > hi else val)


def query_tty_size(fd):
    try:
        packed = fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\x00" * 8)
        rows, cols, _, _ = struct.unpack("HHHH", packed)
        return clamp(cols if cols > 0 else 80, 20, 240), clamp(rows if rows > 0 else 24, 5, 200)
    except Exception:
        return 80, 24


def recv_exact(sock, length, deadline=None):
    chunks = bytearray()
    while len(chunks) < length:
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("CHAOSDM1 socket read timed out")
            sock.settimeout(rem)
        piece = sock.recv(length - len(chunks))
        if not piece:
            raise EOFError("CHAOSDM1 socket EOF")
        chunks.extend(piece)
    return bytes(chunks)


def _send_bytes_deadline(sock, data, deadline):
    view = memoryview(data)
    off = 0
    total = len(data)
    while off < total:
        try:
            n = sock.send(view[off:])
            if n <= 0:
                raise OSError("CHAOSDM1 socket write closed")
            off += n
            continue
        except InterruptedError:
            continue
        except BlockingIOError:
            pass
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("CHAOSDM1 socket write timed out")
        _, writable, _ = select.select([], [sock], [], rem)
        if not writable:
            raise TimeoutError("CHAOSDM1 socket write timed out")


_MACOS_ROOT_SYMLINK_TARGETS = {
    "/tmp": "/private/tmp",
    "/var": "/private/var",
}


def _is_safe_parent_dir(parent_dir):
    if not parent_dir:
        return False
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    cur = os.path.abspath(parent_dir)
    while True:
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            expected_target = (
                _MACOS_ROOT_SYMLINK_TARGETS.get(cur) if sys.platform == "darwin" else None
            )
            if (
                expected_target is None
                or (euid is not None and st.st_uid != 0)
                or os.path.realpath(cur) != expected_target
            ):
                return False
            cur = expected_target
            continue
        if not stat.S_ISDIR(st.st_mode):
            return False
        if euid is not None:
            if st.st_uid not in (euid, 0):
                return False
            if (st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX):
                return False
        parent = os.path.dirname(cur)
        if parent == cur:
            return True
        cur = parent


def read_and_consume_token_file(tok_path):
    """Open token file with O_NOFOLLOW, verify regular/owner/nlink/parent/strict mode, then consume once."""
    if not tok_path:
        return None
    parent_dir = os.path.dirname(os.path.abspath(tok_path))
    if not _is_safe_parent_dir(parent_dir):
        return None
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(tok_path, open_flags)
    except OSError:
        return None
    st = None
    raw = bytearray()
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_nlink != 1:
            return None
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            return None
        if stat.S_IMODE(st.st_mode) not in (0o600, 0o400):
            return None
        if st.st_size < 0 or st.st_size > MAX_TOKEN_FILE_BYTES:
            return None
        while len(raw) <= MAX_TOKEN_FILE_BYTES:
            try:
                chunk = os.read(fd, MAX_TOKEN_FILE_BYTES + 1 - len(raw))
            except InterruptedError:
                continue
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > MAX_TOKEN_FILE_BYTES:
            return None
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        lstat_after = os.lstat(tok_path)
        if (
            stat.S_ISREG(lstat_after.st_mode)
            and lstat_after.st_dev == st.st_dev
            and lstat_after.st_ino == st.st_ino
        ):
            os.unlink(tok_path)
    except OSError:
        pass
    try:
        return bytes(raw).decode("ascii").strip()
    except UnicodeDecodeError:
        return None


def send_frame(sock, opcode, payload=b"", timeout_s=WRITE_TIMEOUT_S):
    frame = struct.pack(">BI", opcode, len(payload)) + payload
    _send_bytes_deadline(sock, frame, time.monotonic() + timeout_s)


def write_all_fd(fd, data):
    view = memoryview(data)
    off = 0
    total = len(data)
    while off < total:
        try:
            n = os.write(fd, view[off:])
            if n <= 0:
                break
            off += n
        except InterruptedError:
            continue
        except BlockingIOError:
            select.select([], [fd], [], 0.1)


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: posix_desktop_attach.py <port> [safe_title]\n")
        return 2

    try:
        port = int(sys.argv[1])
    except ValueError:
        sys.stderr.write("Invalid port number.\n")
        return 2
    if port < 1 or port > 65535:
        sys.stderr.write("Port out of range (1-65535).\n")
        return 2
    safe_title = sys.argv[2] if len(sys.argv) >= 3 else ""

    tok_path = os.environ.pop("CHAOS_DESKTOP_ATTACH_TOKEN_FILE", "")
    token_hex = read_and_consume_token_file(tok_path)
    if token_hex is None:
        sys.stderr.write("Missing or invalid CHAOS_DESKTOP_ATTACH_TOKEN_FILE capability grant.\n")
        return 78

    if len(token_hex) != 64:
        sys.stderr.write("Invalid desktop capability token length.\n")
        return 78

    is_tty = os.isatty(0)
    cols, rows = query_tty_size(0) if is_tty else (80, 24)

    sock = None
    sig_r = None
    sig_w = None
    saved_termios = None
    exit_code = 0
    try:
        hs_deadline = time.monotonic() + CONNECT_HANDSHAKE_TIMEOUT_S
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(CONNECT_HANDSHAKE_TIMEOUT_S)
        sock.connect(("127.0.0.1", port))
        sock.setblocking(False)

        sig_r, sig_w = os.pipe()
        os.set_blocking(sig_r, False)
        os.set_blocking(sig_w, False)

        def on_winch(_signum, _frame):
            try:
                os.write(sig_w, b"W")
            except OSError:
                pass

        def on_close_sig(_signum, _frame):
            try:
                os.write(sig_w, b"C")
            except OSError:
                pass

        hs = b"CHAOSDM1" + token_hex.encode("ascii") + struct.pack(">HH", cols, rows)
        _send_bytes_deadline(sock, hs, hs_deadline)
        ack = recv_exact(sock, 10, deadline=hs_deadline)
        if ack[:8] != b"CHAOSDOK" or ack[8] != 0:
            return 78

        if is_tty and safe_title:
            safe_clean = "".join(ch for ch in safe_title if 0x20 <= ord(ch) < 0x7F and ch not in "\x1b\x07")
            write_all_fd(1, f"\x1b]0;{safe_clean}\x07".encode("utf-8"))

        if is_tty:
            saved_termios = termios.tcgetattr(0)
            tty.setraw(0)
            signal.signal(signal.SIGWINCH, on_winch)
        signal.signal(signal.SIGHUP, on_close_sig)
        signal.signal(signal.SIGTERM, on_close_sig)

        stdin_open = True
        rx_buf = bytearray()
        sock.setblocking(False)

        while True:
            watch_r = [sock, sig_r]
            if stdin_open:
                watch_r.append(0)
            try:
                readable, _, _ = select.select(watch_r, [], [], 10.0)
            except InterruptedError:
                continue

            if sig_r in readable:
                try:
                    ev_bytes = os.read(sig_r, 64)
                except OSError:
                    ev_bytes = b""
                if b"C" in ev_bytes:
                    try:
                        send_frame(sock, OP_WINDOW_CLOSED, timeout_s=WRITE_TIMEOUT_S)
                    except OSError:
                        pass
                    return 0
                if b"W" in ev_bytes and is_tty:
                    nc, nr = query_tty_size(0)
                    send_frame(sock, OP_RESIZE, struct.pack(">HH", nc, nr), timeout_s=WRITE_TIMEOUT_S)

            if 0 in readable:
                try:
                    user_bytes = os.read(0, 4096)
                except OSError as exc:
                    if exc.errno == errno.EINTR:
                        user_bytes = b""
                    else:
                        stdin_open = False
                        user_bytes = b""
                if not user_bytes:
                    stdin_open = False
                else:
                    send_frame(sock, OP_DATA, user_bytes, timeout_s=WRITE_TIMEOUT_S)

            if sock in readable:
                try:
                    chunk = sock.recv(32768)
                except BlockingIOError:
                    chunk = None
                if chunk is not None:
                    if not chunk:
                        break
                    rx_buf.extend(chunk)
                    while len(rx_buf) >= 5:
                        op = rx_buf[0]
                        plen = struct.unpack(">I", rx_buf[1:5])[0]
                        if plen > MAX_PAYLOAD:
                            return 1
                        if len(rx_buf) < 5 + plen:
                            break
                        payload = bytes(rx_buf[5 : 5 + plen])
                        del rx_buf[: 5 + plen]
                        if op == OP_DATA and payload:
                            write_all_fd(1, payload)
                        elif op == OP_PING:
                            send_frame(sock, OP_PONG, payload[:8], timeout_s=WRITE_TIMEOUT_S)
                        elif op == OP_EXIT and plen == 4:
                            raw_rc = struct.unpack(">i", payload)[0]
                            exit_code = raw_rc & 0xFF
                            return exit_code
    except (TimeoutError, socket.timeout):
        exit_code = 1
    except (EOFError, OSError):
        pass
    finally:
        if saved_termios is not None:
            try:
                termios.tcsetattr(0, termios.TCSADRAIN, saved_termios)
            except Exception:
                pass
        for fd in (sig_r, sig_w):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
