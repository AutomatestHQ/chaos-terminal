# SPDX-License-Identifier: Apache-2.0
"""Shared non-blocking O_NOFOLLOW 0600 seqlock reader for ChaosTerminal probes."""
from __future__ import annotations

import errno
import json
import math
import os
import stat
import sys
import unicodedata
from pathlib import Path
from typing import Any

MAX_SEQLOCK_LOADS = 5
DEFAULT_MAX_SNAPSHOT_BYTES = 16384
MAX_INT_DIGITS = 64
_DARWIN_FIRMLINKS = (
    frozenset({Path("/var"), Path("/tmp"), Path("/etc")})
    if sys.platform == "darwin"
    else frozenset()
)
_USE_DIRFD_WALK = (
    os.name != "nt"
    and os.open in getattr(os, "supports_dir_fd", set())
    and getattr(os, "O_DIRECTORY", 0) != 0
    and getattr(os, "O_NOFOLLOW", 0) != 0
)
_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


class SeqlockProbeError(ValueError):
    """Raised when a file or seqlock snapshot violates safety or schema invariants."""


def is_link_or_junction(path: Path) -> bool:
    if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
        return True
    if os.name == "nt":
        try:
            st = os.lstat(path)
        except OSError:
            return False
        return bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR)
    return False


def _extract_raw_path(path: Path | str) -> str:
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise SeqlockProbeError(f"invalid path: {exc}") from exc
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise SeqlockProbeError("invalid path")
    return raw


def _is_multi_slash_root(raw: str) -> bool:
    return os.name != "nt" and len(raw) >= 2 and raw.strip("/") == ""


def _has_trailing_slash(raw: str) -> bool:
    if os.name == "nt":
        return raw.endswith(("/", "\\"))
    return raw.endswith("/")


def _raw_split_parts(raw: str) -> list[str]:
    return (raw.replace("\\", "/") if os.name == "nt" else raw).split("/")


def _raw_has_dot_leaf(raw: str) -> bool:
    nonempty = [p for p in _raw_split_parts(raw) if p]
    return bool(nonempty) and nonempty[-1] in (".", "..")


def _raw_has_dotdot(raw: str) -> bool:
    return ".." in _raw_split_parts(raw)


def _normalize_leading_slashes(raw: str) -> str:
    if os.name != "nt" and raw.startswith("//"):
        stripped = raw.lstrip("/")
        if not stripped:
            return raw
        return "/" + stripped
    return raw


def _to_abs_path(path: Path | str) -> Path:
    raw = _extract_raw_path(path)
    if _is_multi_slash_root(raw):
        raise SeqlockProbeError(f"invalid path: {path}")
    raw = _normalize_leading_slashes(raw)
    try:
        p = Path(raw)
        return p if p.is_absolute() else (Path.cwd() / p)
    except (OSError, ValueError) as exc:
        raise SeqlockProbeError(f"invalid path: {exc}") from exc


def has_symlink_ancestor(path: Path | str) -> bool:
    cur = _to_abs_path(path)
    if cur not in _DARWIN_FIRMLINKS and is_link_or_junction(cur):
        return True
    for anc in cur.parents:
        if anc in _DARWIN_FIRMLINKS:
            continue
        if is_link_or_junction(anc):
            return True
    return False


def _open_read_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )


def _open_dir_flags(*, follow_firmlink: bool = False) -> int:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    if not follow_firmlink:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    return flags


def open_dir_nofollow(path: Path | str) -> int:
    """Open a directory without following symlinks at any ancestor (POSIX dir_fd walk)."""
    raw = _extract_raw_path(path)
    if _is_multi_slash_root(raw):
        raise SeqlockProbeError(f"invalid path: {path}")
    if _raw_has_dotdot(raw):
        raise SeqlockProbeError(f"parent traversal refused: {path}")
    if _raw_has_dot_leaf(raw):
        raise SeqlockProbeError(f"invalid path: {path}")
    cur = _to_abs_path(raw)
    if not _USE_DIRFD_WALK:
        raise SeqlockProbeError("dir_fd walk unavailable on this platform")
    parts = cur.parts
    if not parts or parts[0] != "/":
        raise SeqlockProbeError(f"invalid absolute path: {path}")
    if ".." in parts:
        raise SeqlockProbeError(f"parent traversal refused: {path}")
    try:
        fd = os.open("/", _open_dir_flags())
    except OSError as exc:
        raise SeqlockProbeError(f"open failed for /: {exc}") from exc
    acc = Path("/")
    for part in parts[1:]:
        if part in ("", "."):
            continue
        if part == "..":
            os.close(fd)
            raise SeqlockProbeError(f"parent traversal refused: {path}")
        acc = acc / part
        follow = acc in _DARWIN_FIRMLINKS
        try:
            nxt = os.open(part, _open_dir_flags(follow_firmlink=follow), dir_fd=fd)
        except OSError as exc:
            os.close(fd)
            if exc.errno == errno.ELOOP:
                raise SeqlockProbeError(f"symlink refused: {path}") from exc
            raise SeqlockProbeError(f"open failed for {path}: {exc}") from exc
        os.close(fd)
        fd = nxt
    return fd


def open_child_dir_nofollow(dir_fd: int, name: str, label: str = "") -> int:
    """Open a direct child directory by name relative to an already-verified dir_fd."""
    if not name or "/" in name or "\x00" in name or name in (".", ".."):
        raise SeqlockProbeError(f"invalid directory name: {name!r}")
    shown = label or name
    try:
        return os.open(name, _open_dir_flags(), dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SeqlockProbeError(f"symlink refused: {shown}") from exc
        raise SeqlockProbeError(f"open failed for {shown}: {exc}") from exc


def _open_file_nofollow(path: Path | str) -> int:
    raw = _extract_raw_path(path)
    if _is_multi_slash_root(raw) or _has_trailing_slash(raw) or _raw_has_dot_leaf(raw):
        raise SeqlockProbeError(f"non-regular file refused: {path}")
    if os.name != "nt" and _raw_has_dotdot(raw):
        raise SeqlockProbeError(f"parent traversal refused: {path}")
    cur = _to_abs_path(raw)
    if os.name != "nt" and ".." in cur.parts:
        raise SeqlockProbeError(f"parent traversal refused: {path}")
    if not _USE_DIRFD_WALK:
        parts = cur.parts
        if not parts or (os.name != "nt" and (parts[0] != "/" or len(parts) == 1)):
            raise SeqlockProbeError(f"non-regular file refused: {path}")
        if parts[-1] in ("", ".", ".."):
            raise SeqlockProbeError(f"non-regular file refused: {path}")
        if has_symlink_ancestor(cur):
            raise SeqlockProbeError(f"symlink refused: {path}")
        try:
            pre = os.lstat(cur)
        except OSError as exc:
            raise SeqlockProbeError(f"open failed for {path}: {exc}") from exc
        if stat.S_ISLNK(pre.st_mode) or not stat.S_ISREG(pre.st_mode):
            raise SeqlockProbeError(f"non-regular file refused: {path}")
        try:
            fd = os.open(str(cur), _open_read_flags())
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SeqlockProbeError(f"symlink refused: {path}") from exc
            raise SeqlockProbeError(f"open failed for {path}: {exc}") from exc
        except ValueError as exc:
            raise SeqlockProbeError(f"invalid path: {path}") from exc
        try:
            post = os.fstat(fd)
        except OSError as exc:
            os.close(fd)
            raise SeqlockProbeError(f"open failed for {path}: {exc}") from exc
        if not stat.S_ISREG(post.st_mode) or (post.st_dev, post.st_ino) != (pre.st_dev, pre.st_ino):
            os.close(fd)
            raise SeqlockProbeError(f"symlink refused: {path}")
        return fd

    parts = cur.parts
    if not parts or parts[0] != "/" or len(parts) == 1:
        raise SeqlockProbeError(f"non-regular file refused: {path}")
    leaf = parts[-1]
    if leaf in ("", ".", ".."):
        raise SeqlockProbeError(f"non-regular file refused: {path}")
    parent_fd = open_dir_nofollow(cur.parent)
    try:
        return os.open(leaf, _open_read_flags(), dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SeqlockProbeError(f"symlink refused: {path}") from exc
        raise SeqlockProbeError(f"open failed for {path}: {exc}") from exc
    except ValueError as exc:
        raise SeqlockProbeError(f"invalid path: {path}") from exc
    finally:
        os.close(parent_fd)


def _read_fd_bounded(
    fd: int,
    label: str,
    *,
    require_mode_0600: bool = False,
    reject_hardlink: bool = False,
    max_bytes: int = DEFAULT_MAX_SNAPSHOT_BYTES,
) -> tuple[bytes, tuple[int, int]]:
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SeqlockProbeError(f"non-regular file refused: {label}")
        # Explicit Windows skip: POSIX 0600 mode/uid and hardlink st_nlink semantics
        # are enforced on POSIX hosts; Windows relies on NTFS ACLs and reparse checks.
        if os.name != "nt":
            if require_mode_0600:
                uid = os.geteuid() if hasattr(os, "geteuid") else (os.getuid() if hasattr(os, "getuid") else None)
                if uid is None:
                    raise SeqlockProbeError(f"unable to verify snapshot owner: {label}")
                if st.st_uid != uid:
                    raise SeqlockProbeError(f"snapshot owner mismatch: {label}")
                mode = stat.S_IMODE(st.st_mode)
                if mode != 0o600:
                    raise SeqlockProbeError(f"expected 0o600 mode on {label}, got {oct(mode)}")
            if (require_mode_0600 or reject_hardlink) and st.st_nlink != 1:
                raise SeqlockProbeError(f"hardlinked file refused: {label}")
        if st.st_size > max_bytes:
            raise SeqlockProbeError(f"file exceeds {max_bytes} byte cap: {label}")
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(fd, max_bytes - total + 1)
            except OSError as exc:
                raise SeqlockProbeError(f"read failed for {label}: {exc}") from exc
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SeqlockProbeError(f"file grew past {max_bytes} byte cap: {label}")
            chunks.append(chunk)
        return b"".join(chunks), (st.st_dev, st.st_ino)
    finally:
        os.close(fd)


def read_regular_at_dirfd(
    dir_fd: int,
    name: str,
    label: str = "",
    *,
    require_mode_0600: bool = False,
    reject_hardlink: bool = False,
    max_bytes: int = DEFAULT_MAX_SNAPSHOT_BYTES,
) -> bytes:
    """Safely read a regular file relative to a verified POSIX dir_fd."""
    if max_bytes < 0:
        raise SeqlockProbeError("max_bytes must be >= 0")
    if not name or "/" in name or "\x00" in name or name in (".", ".."):
        raise SeqlockProbeError(f"invalid filename: {name!r}")
    shown = label or name
    try:
        fd = os.open(name, _open_read_flags(), dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SeqlockProbeError(f"symlink refused: {shown}") from exc
        raise SeqlockProbeError(f"open failed for {shown}: {exc}") from exc
    data, _ = _read_fd_bounded(
        fd,
        shown,
        require_mode_0600=require_mode_0600,
        reject_hardlink=reject_hardlink,
        max_bytes=max_bytes,
    )
    return data


def read_regular_with_ident(
    path: Path,
    *,
    require_mode_0600: bool = False,
    reject_hardlink: bool = False,
    max_bytes: int = DEFAULT_MAX_SNAPSHOT_BYTES,
) -> tuple[bytes, tuple[int, int]]:
    """Safely read a regular file and return (bytes, (st_dev, st_ino)) for seqlock checks."""
    if max_bytes < 0:
        raise SeqlockProbeError("max_bytes must be >= 0")
    fd = _open_file_nofollow(path)
    return _read_fd_bounded(
        fd,
        str(path),
        require_mode_0600=require_mode_0600,
        reject_hardlink=reject_hardlink,
        max_bytes=max_bytes,
    )


_read_regular_with_ident = read_regular_with_ident


def read_regular_bounded(
    path: Path,
    *,
    require_mode_0600: bool = False,
    reject_hardlink: bool = False,
    max_bytes: int = DEFAULT_MAX_SNAPSHOT_BYTES,
) -> bytes:
    """Safely read a regular file with O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC and size cap."""
    data, _ = _read_regular_with_ident(
        path,
        require_mode_0600=require_mode_0600,
        reject_hardlink=reject_hardlink,
        max_bytes=max_bytes,
    )
    return data


def reject_non_finite(token: str) -> Any:
    raise SeqlockProbeError(f"non-finite JSON constant: {token}")


def parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise SeqlockProbeError(f"non-finite JSON float: {token}")
    return val


def parse_bounded_int(token: str) -> int:
    if len(token.lstrip("+-")) > MAX_INT_DIGITS:
        raise SeqlockProbeError(f"JSON integer exceeds {MAX_INT_DIGITS} digits")
    return int(token)


def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise SeqlockProbeError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


_reject_non_finite = reject_non_finite
_parse_finite_float = parse_finite_float
_parse_bounded_int = parse_bounded_int
_no_duplicate_keys = no_duplicate_keys


def read_seqlock_snapshot(
    path: str | Path,
    *,
    max_bytes: int = DEFAULT_MAX_SNAPSHOT_BYTES,
    max_loads: int = MAX_SEQLOCK_LOADS,
) -> dict[str, Any]:
    """Read a 0600 even-seq JSON snapshot with double-read + inode check in <= 5 loads."""
    if type(max_loads) is not int or max_loads < 2:
        raise SeqlockProbeError("seqlock requires at least 2 loads")
    raw_path = _extract_raw_path(path)
    if _is_multi_slash_root(raw_path) or _has_trailing_slash(raw_path) or _raw_has_dot_leaf(raw_path):
        raise SeqlockProbeError(f"non-regular file refused: {path}")
    try:
        target = Path(_normalize_leading_slashes(raw_path))
    except (TypeError, ValueError) as exc:
        raise SeqlockProbeError(f"invalid path: {exc}") from exc
    budget = min(max_loads, MAX_SEQLOCK_LOADS)
    prev_raw: bytes | None = None
    prev_ident: tuple[int, int] | None = None
    prev_obj: dict[str, Any] | None = None
    prev_seq: int | None = None
    last_err = "unreadable snapshot"
    for _ in range(budget):
        raw, ident = _read_regular_with_ident(target, require_mode_0600=True, max_bytes=max_bytes)
        try:
            obj = json.loads(
                raw.decode("utf-8"),
                parse_constant=_reject_non_finite,
                parse_float=_parse_finite_float,
                parse_int=_parse_bounded_int,
                object_pairs_hook=_no_duplicate_keys,
            )
        except SeqlockProbeError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            prev_raw = None
            prev_ident = None
            prev_obj = None
            prev_seq = None
            last_err = f"invalid snapshot JSON: {exc}"
            continue
        except ValueError as exc:
            raise SeqlockProbeError(f"invalid snapshot JSON value: {exc}") from exc
        if not isinstance(obj, dict):
            raise SeqlockProbeError("snapshot must be a JSON object")
        seq = obj.get("seq")
        if type(seq) is not int or seq < 0:
            raise SeqlockProbeError(f"invalid seq={seq!r}")
        if seq % 2 != 0:
            prev_raw = None
            prev_ident = None
            prev_obj = None
            prev_seq = None
            last_err = f"odd seq={seq} (writer active)"
            continue
        if (
            prev_raw is not None
            and raw == prev_raw
            and ident == prev_ident
            and seq == prev_seq
            and prev_obj is not None
        ):
            return prev_obj
        prev_raw = raw
        prev_ident = ident
        prev_obj = obj
        prev_seq = seq
        last_err = "torn read across double-check"
    raise SeqlockProbeError(f"seqlock failed within {budget} load(s): {last_err}")


def strict_int(snap: dict[str, Any], key: str, default: int | None = None) -> int | None:
    if key not in snap:
        return default
    val = snap[key]
    return val if type(val) is int else None


def strict_float(snap: dict[str, Any], key: str, default: float | None = None) -> float | None:
    if key not in snap:
        return default
    val = snap[key]
    if type(val) not in (int, float):
        return None
    try:
        fval = float(val)
    except (OverflowError, ValueError):
        return None
    return fval if math.isfinite(fval) else None


def strict_bool(snap: dict[str, Any], key: str, default: bool | None = None) -> bool | None:
    if key not in snap:
        return default
    val = snap[key]
    return val if type(val) is bool else None


def has_control_chars(text: str) -> bool:
    return any(unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES for ch in text)
