#!/usr/bin/env python3
"""Mobile Tap-Task 2-3 Reference-Reel + 1-Prompt Dispatcher & Seqlock Render-Stage HUD.

Frozen Android baseline: versionName="4.3.5", versionCode="31".
Enforces <= 48 KiB mTLS 1.3 UTF-8 JSON frames, 4-color status keys, and SIGWINCH-free
0600 atomic even-sequence seqlock HUD updates using shared dir_fd/O_NOFOLLOW I/O.
"""
from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

try:
    from . import _seqlock_probe_io as _io
except ImportError:
    _SCRIPTS_DIR = str(Path(__file__).resolve().parent)
    if _SCRIPTS_DIR not in sys.path:
        sys.path.insert(0, _SCRIPTS_DIR)
    import _seqlock_probe_io as _io  # type: ignore[no-redef]

FROZEN_VERSION_NAME: str = "4.3.5"
FROZEN_VERSION_CODE: str = "31"
MAX_MTLS_FRAME_BYTES: int = 49_152
MAX_SESSION_ID_CHARS: int = 128
MAX_BRAND_TARGET_CHARS: int = 64
MAX_REEL_DEPTH: int = 16
MAX_SEQLOCK_SEQ: int = 10**18
_ALLOWED_TEXT_WS: frozenset[str] = frozenset({"\t", "\n", "\r"})

PIPELINE_STAGES: tuple[str, ...] = (
    "ingest",
    "whisper",
    "style_card",
    "plan",
    "animate",
    "master",
    "qa",
)

HUD_STATUS_COLORS: Mapping[str, str] = {
    "ACTIVE": "GREEN",
    "QUEUED": "AMBER",
    "BLOCKED": "CRIMSON",
    "IDLE": "SLATE",
}


class MobileTapTaskError(ValueError):
    """Raised when a mobile Tap-Task reel dispatch violates framing, safety, or count limits."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _has_unsafe_text_controls(text: str, *, allow_ws: bool) -> bool:
    for ch in text:
        if allow_ws and ch in _ALLOWED_TEXT_WS:
            continue
        if _io.has_control_chars(ch):
            return True
    return False


def _validate_safe_token(value: Any, *, field: str, max_chars: int) -> str:
    if not isinstance(value, str):
        raise MobileTapTaskError("INVALID_FIELD", f"{field} must be a string")
    if _has_unsafe_text_controls(value, allow_ws=False):
        raise MobileTapTaskError("INVALID_FIELD", f"{field} contains unsafe control characters")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > max_chars:
        raise MobileTapTaskError("INVALID_FIELD", f"{field} length must be 1..{max_chars}")
    return cleaned


def _validate_reel_value(value: Any, *, depth: int = 0) -> Any:
    if depth > MAX_REEL_DEPTH:
        raise MobileTapTaskError("REEL_ENTRY_INVALID", f"reel digest nesting exceeds {MAX_REEL_DEPTH}")
    if value is None or type(value) in (bool, int):
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise MobileTapTaskError("PAYLOAD_INVALID", "non-finite float in reel digest")
        return value
    if type(value) is str:
        if _has_unsafe_text_controls(value, allow_ws=True):
            raise MobileTapTaskError("REEL_ENTRY_INVALID", "reel digest string contains unsafe control characters")
        return value
    if isinstance(value, Mapping):
        clean: dict[str, Any] = {}
        for k, v in value.items():
            if type(k) is not str:
                raise MobileTapTaskError("REEL_ENTRY_INVALID", "reel digest keys must be strings")
            if not k or _has_unsafe_text_controls(k, allow_ws=False):
                raise MobileTapTaskError("REEL_ENTRY_INVALID", "reel digest key contains unsafe control characters")
            clean[k] = _validate_reel_value(v, depth=depth + 1)
        return clean
    if isinstance(value, (list, tuple)):
        return [_validate_reel_value(item, depth=depth + 1) for item in value]
    raise MobileTapTaskError("PAYLOAD_INVALID", f"unsupported JSON type in reel digest: {type(value).__name__}")


def _encode_envelope(
    *,
    session_id: str,
    idx: int,
    tot: int,
    payload_sha: str,
    data_slice: str,
) -> bytes:
    return json.dumps(
        {
            "t": "tap_task_reel",
            "sid": session_id,
            "idx": idx,
            "tot": tot,
            "sha256": payload_sha,
            "data": data_slice,
        },
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _json_char_escaped_utf8_len(ch: str) -> int:
    # Measure exact byte expansion of a single codepoint inside a JSON string with ensure_ascii=False.
    encoded = json.dumps(ch, ensure_ascii=False).encode("utf-8")
    return len(encoded) - 2


def _slice_json_utf8_bounded(text: str, max_data_bytes: int) -> list[str]:
    if not text:
        return [""]
    slices: list[str] = []
    start = 0
    used = 0
    for idx, ch in enumerate(text):
        ch_bytes = _json_char_escaped_utf8_len(ch)
        if ch_bytes > max_data_bytes:
            raise MobileTapTaskError("MTLS_FRAME_OVERFLOW", "Single codepoint exceeds remaining frame budget")
        if used + ch_bytes > max_data_bytes and idx > start:
            slices.append(text[start:idx])
            start = idx
            used = ch_bytes
        else:
            used += ch_bytes
    slices.append(text[start:])
    return slices


def build_mtls_tap_task_frames(
    *,
    session_id: str,
    topic_prompt: str,
    reel_digests: Sequence[Mapping[str, Any]],
    brand_target: str = "automatest",
    max_frame_bytes: int = MAX_MTLS_FRAME_BYTES,
) -> list[bytes]:
    """Serialize a mobile Tap-Task request (2-3 reference reels + 1 prompt) into <= 48 KiB mTLS 1.3 frames."""
    if type(max_frame_bytes) is not int or max_frame_bytes <= 512 or max_frame_bytes > MAX_MTLS_FRAME_BYTES:
        raise MobileTapTaskError("FRAME_CAP_INVALID", f"max_frame_bytes must be 513..{MAX_MTLS_FRAME_BYTES}")
    clean_sid = _validate_safe_token(session_id, field="session_id", max_chars=MAX_SESSION_ID_CHARS)
    clean_brand = _validate_safe_token(brand_target, field="brand_target", max_chars=MAX_BRAND_TARGET_CHARS)
    if not isinstance(reel_digests, Sequence) or isinstance(reel_digests, (str, bytes, bytearray)):
        raise MobileTapTaskError("REEL_COUNT_INVALID", "reel_digests must be a sequence of mappings")
    if not (2 <= len(reel_digests) <= 3):
        raise MobileTapTaskError("REEL_COUNT_INVALID", "Tap-Task requires 2 or 3 reference reels")
    clean_reels: list[dict[str, Any]] = []
    for digest in reel_digests:
        if not isinstance(digest, Mapping):
            raise MobileTapTaskError("REEL_ENTRY_INVALID", "Each reel digest must be a mapping")
        clean_reels.append(_validate_reel_value(digest))
    if not isinstance(topic_prompt, str):
        raise MobileTapTaskError("PROMPT_EMPTY", "Topic prompt must be a string")
    if _has_unsafe_text_controls(topic_prompt, allow_ws=True):
        raise MobileTapTaskError("PROMPT_INVALID", "Topic prompt contains unsafe control characters")
    clean_prompt = " ".join(topic_prompt.strip().split())
    if not clean_prompt:
        raise MobileTapTaskError("PROMPT_EMPTY", "Topic prompt cannot be empty")

    try:
        payload_text = json.dumps(
            {
                "schema": "chaos-terminal.tap-task.v1",
                "version_name": FROZEN_VERSION_NAME,
                "version_code": FROZEN_VERSION_CODE,
                "session_id": clean_sid,
                "brand_target": clean_brand,
                "topic_prompt": clean_prompt,
                "reels": clean_reels,
            },
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        )
        payload_bytes = payload_text.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise MobileTapTaskError("PAYLOAD_INVALID", f"Payload is not strict UTF-8 JSON: {exc}") from exc

    payload_sha = hashlib.sha256(payload_bytes).hexdigest()

    # Reserve exact overhead assuming up to 6-digit idx/tot counters; tighten once if tot needs more digits.
    empty_env = _encode_envelope(
        session_id=clean_sid,
        idx=999_999,
        tot=999_999,
        payload_sha=payload_sha,
        data_slice="",
    )
    data_budget = max_frame_bytes - len(empty_env)
    if data_budget <= 0:
        raise MobileTapTaskError("MTLS_FRAME_OVERFLOW", "Envelope metadata exceeds max_frame_bytes")

    slices = _slice_json_utf8_bounded(payload_text, data_budget)
    tot = len(slices)
    if tot > 999_999:
        raise MobileTapTaskError("MTLS_FRAME_OVERFLOW", f"Chunk count {tot} exceeds envelope digit reserve")

    frames: list[bytes] = []
    for idx, chunk in enumerate(slices):
        envelope = _encode_envelope(
            session_id=clean_sid,
            idx=idx,
            tot=tot,
            payload_sha=payload_sha,
            data_slice=chunk,
        )
        if len(envelope) > max_frame_bytes or len(envelope) > MAX_MTLS_FRAME_BYTES:
            raise MobileTapTaskError("MTLS_FRAME_OVERFLOW", f"Frame {idx} size {len(envelope)} exceeds {max_frame_bytes} B")
        frames.append(envelope)
    return frames


def _open_or_create_dir_nofollow(parent: Path) -> int:
    cur = _io._to_abs_path(parent)
    parts = cur.parts
    if not parts or parts[0] not in ("/", "//"):
        raise MobileTapTaskError("UNSAFE_PATH", f"invalid absolute directory: {parent}")
    try:
        fd = os.open("/", _io._open_dir_flags())
    except OSError as exc:
        raise MobileTapTaskError("IO_ERROR", f"open failed for /: {exc}") from exc
    acc = Path("/")
    for part in parts[1:]:
        if part in ("", "."):
            continue
        if part == "..":
            os.close(fd)
            raise MobileTapTaskError("UNSAFE_PATH", f"parent traversal refused: {parent}")
        acc = acc / part
        follow = acc in _io._DARWIN_FIRMLINKS
        try:
            nxt = os.open(part, _io._open_dir_flags(follow_firmlink=follow), dir_fd=fd)
        except FileNotFoundError:
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            except OSError as exc:
                os.close(fd)
                raise MobileTapTaskError("IO_ERROR", f"failed to create directory {acc}: {exc}") from exc
            try:
                nxt = _io.open_child_dir_nofollow(fd, part, str(acc))
            except _io.SeqlockProbeError as exc:
                os.close(fd)
                raise MobileTapTaskError("UNSAFE_PATH", str(exc)) from exc
        except OSError as exc:
            os.close(fd)
            code = "UNSAFE_PATH" if exc.errno == errno.ELOOP else "IO_ERROR"
            raise MobileTapTaskError(code, f"open failed for {acc}: {exc}") from exc
        os.close(fd)
        fd = nxt
    return fd


def write_seqlock_render_hud(
    hud_path: Path,
    *,
    prev_even_seq: int,
    stage: str,
    status_key: str,
    active_session: bool,
) -> dict[str, Any]:
    """Write 0600 atomic even-sequence seqlock HUD telemetry without emitting SIGWINCH resize events."""
    if type(prev_even_seq) is not int or prev_even_seq < 0 or (prev_even_seq % 2) != 0:
        raise MobileTapTaskError("SEQLOCK_NOT_EVEN", f"prev_even_seq={prev_even_seq!r} must be a non-negative even int")
    next_even_seq = prev_even_seq + 2
    if next_even_seq > MAX_SEQLOCK_SEQ:
        raise MobileTapTaskError("SEQLOCK_SEQ_OVERFLOW", f"next_even_seq exceeds MAX_SEQLOCK_SEQ={MAX_SEQLOCK_SEQ}")
    if stage not in PIPELINE_STAGES:
        raise MobileTapTaskError("UNKNOWN_STAGE", f"Unsupported stage {stage!r}")
    if status_key not in HUD_STATUS_COLORS:
        raise MobileTapTaskError("UNKNOWN_STATUS_KEY", f"Unsupported status_key {status_key!r}")
    if type(active_session) is not bool:
        raise MobileTapTaskError("INVALID_FIELD", "active_session must be a bool")

    target = Path(hud_path)
    if not target.name or target.name in (".", "..") or "\x00" in str(target):
        raise MobileTapTaskError("UNSAFE_PATH", "invalid hud_path")

    stage_idx = PIPELINE_STAGES.index(stage) + 1
    doc: dict[str, Any] = {
        "seq": next_even_seq,
        "stage": stage,
        "stage_progress": f"{stage_idx}/{len(PIPELINE_STAGES)}",
        "status_key": status_key,
        "status_color": HUD_STATUS_COLORS[status_key],
        "drawer_brightness": "bright" if active_session else "dimmed",
        "sigwinch_emitted": False,
    }
    encoded = (json.dumps(doc, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    if len(encoded) > _io.DEFAULT_MAX_SNAPSHOT_BYTES or len(encoded) > MAX_MTLS_FRAME_BYTES:
        raise MobileTapTaskError("MTLS_FRAME_OVERFLOW", f"HUD snapshot exceeds {_io.DEFAULT_MAX_SNAPSHOT_BYTES} B")

    if _io._USE_DIRFD_WALK:
        dir_fd = _open_or_create_dir_nofollow(target.parent)
        try:
            try:
                leaf_st = os.stat(target.name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                leaf_st = None
            if leaf_st is not None and stat.S_ISLNK(leaf_st.st_mode):
                raise MobileTapTaskError("UNSAFE_PATH", "symlink target refused")
            if leaf_st is not None and not stat.S_ISREG(leaf_st.st_mode):
                raise MobileTapTaskError("UNSAFE_PATH", "non-regular target refused")
            tmp_leaf = f".tap-hud-{secrets.token_hex(8)}.tmp"
            open_flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            fd = os.open(tmp_leaf, open_flags, 0o600, dir_fd=dir_fd)
            fd_owned = True
            try:
                os.fchmod(fd, 0o600)
                handle = os.fdopen(fd, "wb")
                fd_owned = False
                with handle:
                    handle.write(encoded)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_leaf, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.fsync(dir_fd)
            finally:
                if fd_owned:
                    os.close(fd)
                try:
                    os.unlink(tmp_leaf, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
        finally:
            os.close(dir_fd)
    else:
        parent_abs = _io._to_abs_path(target.parent)
        if _io.has_symlink_ancestor(parent_abs):
            raise MobileTapTaskError("UNSAFE_PATH", "symlink target refused")
        parent_abs.mkdir(parents=True, exist_ok=True)
        if _io.has_symlink_ancestor(parent_abs) or _io.is_link_or_junction(parent_abs / target.name):
            raise MobileTapTaskError("UNSAFE_PATH", "symlink target refused")
        fd, tmp_name = tempfile.mkstemp(prefix=".tap-hud-", dir=str(parent_abs))
        fd_owned = True
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            handle = os.fdopen(fd, "wb")
            fd_owned = False
            with handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            if _io.is_link_or_junction(parent_abs / target.name):
                raise MobileTapTaskError("UNSAFE_PATH", "symlink target refused")
            os.replace(tmp_name, parent_abs / target.name)
        finally:
            if fd_owned:
                os.close(fd)
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
    return doc
