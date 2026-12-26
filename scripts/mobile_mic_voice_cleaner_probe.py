#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mobile phone-mic raw-linear PTT capture negotiator, <=48 KiB mTLS framer, and 4-color seqlock HUD probe."""
from __future__ import annotations

import errno
import json
import math
import os
import re
import secrets
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
import _seqlock_probe_io as _io  # noqa: E402

MAX_MTLS_VOICE_FRAME_BYTES = 49_152  # 48 KiB hard mTLS 1.3 frame cap
MTLS_ENVELOPE_RESERVE_BYTES = 512
DEFAULT_MAX_PCM_PAYLOAD_BYTES = 45_056
MAX_HUD_TELEMETRY_KEYS = 32
MAX_HUD_STRING_CHARS = 64

ANDROID_SOURCE_UNPROCESSED = 9
ANDROID_SOURCE_VOICE_RECOGNITION = 6
ANDROID_SOURCE_VOICE_COMMUNICATION = 7

_FORBIDDEN_PII_KEY_TOKENS = (
    "transcript",
    "spoken",
    "utterance",
    "prompt",
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "bearer",
    "email",
    "phone_number",
    "audio_bytes",
    "raw_audio",
)
_INLINE_SECRET_RE = re.compile(
    r"(?:bearer\s+\S+|ghp_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{10,}|akia[0-9a-z]{12,}|(?:password|passwd|secret|token)\s*[:=]\s*\S+)",
    re.IGNORECASE,
)


def negotiate_android_raw_mic_source(
    *,
    supports_unprocessed_property: bool,
    requested_source: int | None = None,
) -> dict[str, Any]:
    """Select linear Android mic source, blocking VOICE_COMMUNICATION OEM AGC/gate pumping."""
    if not isinstance(supports_unprocessed_property, bool):
        raise ValueError("supports_unprocessed_property must be a bool")
    if requested_source is not None:
        if type(requested_source) is not int:
            raise ValueError("requested_source must be an int or None")
        if requested_source == ANDROID_SOURCE_VOICE_COMMUNICATION:
            return {
                "ok": False,
                "error_code": "OEM_AGC_SOURCE_FORBIDDEN",
                "reason": "VOICE_COMMUNICATION applies handset AGC and noise gating that corrupt AutoEQ and dereverb.",
            }
        if requested_source not in (ANDROID_SOURCE_UNPROCESSED, ANDROID_SOURCE_VOICE_RECOGNITION):
            return {
                "ok": False,
                "error_code": "UNSUPPORTED_MIC_SOURCE",
                "reason": "Only UNPROCESSED (9) or VOICE_RECOGNITION (6) raw-linear capture sources are allowed.",
            }
    if requested_source == ANDROID_SOURCE_UNPROCESSED and not supports_unprocessed_property:
        chosen = ANDROID_SOURCE_VOICE_RECOGNITION
    elif requested_source is not None:
        chosen = requested_source
    else:
        chosen = ANDROID_SOURCE_UNPROCESSED if supports_unprocessed_property else ANDROID_SOURCE_VOICE_RECOGNITION
    return {
        "ok": True,
        "android_audio_source": chosen,
        "source_name": "UNPROCESSED" if chosen == ANDROID_SOURCE_UNPROCESSED else "VOICE_RECOGNITION",
        "pre_agc_disabled": True,
    }


def chunk_pcm_for_mtls(
    pcm_bytes: bytes,
    *,
    max_payload_bytes: int = DEFAULT_MAX_PCM_PAYLOAD_BYTES,
) -> list[bytes]:
    """Split PCM16 mono stream into even-byte chunks fitting inside <=48 KiB mTLS frames."""
    if not isinstance(pcm_bytes, (bytes, bytearray)):
        raise ValueError("pcm_bytes must be bytes")
    if len(pcm_bytes) % 2 != 0:
        raise ValueError("pcm_bytes must have an even byte length for PCM16 framing")
    if (
        type(max_payload_bytes) is not int
        or max_payload_bytes < 2
        or max_payload_bytes > (MAX_MTLS_VOICE_FRAME_BYTES - MTLS_ENVELOPE_RESERVE_BYTES)
    ):
        raise ValueError("max_payload_bytes exceeds safe mTLS 1.3 48 KiB envelope ceiling")
    raw = bytes(pcm_bytes)
    step = max_payload_bytes - (max_payload_bytes % 2)
    return [raw[i : i + step] for i in range(0, len(raw), step)] if raw else []


def _safe_float(val: Any) -> float | None:
    if isinstance(val, bool) or type(val) not in (int, float):
        return None
    try:
        out = float(val)
    except (OverflowError, ValueError):
        return None
    return out if math.isfinite(out) else None


def classify_hud_status_color(
    *,
    dialog_lufs: float,
    crest_db: float,
    plosive_clips: int,
) -> str:
    """Map live mobile-mic telemetry to Chaos Terminal 4-color status key (green/cyan/amber/red)."""
    lufs_val = _safe_float(dialog_lufs)
    crest_val = _safe_float(crest_db)
    if lufs_val is None or crest_val is None or type(plosive_clips) is not int or plosive_clips < 0:
        return "red"
    if plosive_clips > 2 or crest_val < 8.0:
        return "red"
    if plosive_clips > 0 or abs(lufs_val - (-16.0)) > 2.5:
        return "amber"
    if abs(lufs_val - (-16.0)) <= 1.0 and crest_val >= 12.5:
        return "green"
    return "cyan"


def _is_forbidden_pii_key(key: str) -> bool:
    lowered = key.lower()
    return any(tok in lowered for tok in _FORBIDDEN_PII_KEY_TOKENS)


def _sanitize_telemetry(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")
    if len(payload) > MAX_HUD_TELEMETRY_KEYS:
        raise ValueError(f"payload exceeds {MAX_HUD_TELEMETRY_KEYS} telemetry keys")
    clean: dict[str, Any] = {}
    for key, value in payload.items():
        if not isinstance(key, str) or not key or len(key) > MAX_HUD_STRING_CHARS or _io.has_control_chars(key):
            raise ValueError("invalid telemetry key")
        if _is_forbidden_pii_key(key):
            clean[f"scrubbed_{key}_chars"] = len(value) if isinstance(value, (str, bytes, bytearray)) else 1
            continue
        if isinstance(value, bool):
            clean[key] = value
        elif type(value) is int:
            clean[key] = value
        elif type(value) is float:
            if not math.isfinite(value):
                raise ValueError(f"non-finite telemetry float for {key}")
            clean[key] = value
        elif isinstance(value, str):
            if len(value) > MAX_HUD_STRING_CHARS or _io.has_control_chars(value):
                raise ValueError(f"unsafe telemetry string for {key}")
            if _INLINE_SECRET_RE.search(value):
                clean[f"scrubbed_{key}_chars"] = len(value)
                continue
            clean[key] = value
        elif value is None:
            clean[key] = None
        else:
            raise ValueError(f"unsupported telemetry value type for {key}")
    return clean


def _parse_metric_float(payload: dict[str, Any], key: str) -> float:
    if key not in payload:
        return float("nan")
    parsed = _safe_float(payload[key])
    return parsed if parsed is not None else float("nan")


def _parse_metric_int(payload: dict[str, Any], key: str) -> int:
    if key not in payload:
        return -1
    raw = payload[key]
    return raw if type(raw) is int else -1


def _open_or_create_dir_nofollow(parent: Path) -> int:
    cur = _io._to_abs_path(parent)
    if _io.has_symlink_ancestor(cur):
        raise ValueError("symlink target refused")
    parts = cur.parts
    if not parts or parts[0] not in ("/", "//"):
        raise ValueError(f"invalid absolute path: {parent}")
    fd = _io.open_dir_nofollow("/")
    acc = Path("/")
    for part in parts[1:]:
        if part in ("", "."):
            continue
        if part == "..":
            os.close(fd)
            raise ValueError(f"parent traversal refused: {parent}")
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
                raise ValueError(f"failed to create directory {acc}: {exc}") from exc
            try:
                nxt = _io.open_child_dir_nofollow(fd, part, str(acc))
            except _io.SeqlockProbeError as exc:
                os.close(fd)
                raise ValueError(str(exc)) from exc
        except OSError as exc:
            os.close(fd)
            raise ValueError("symlink target refused" if exc.errno == errno.ELOOP else f"open failed: {exc}") from exc
        os.close(fd)
        fd = nxt
    return fd


def write_seqlock_hud_snapshot(target_path: Path, payload: dict[str, Any], seq: int) -> dict[str, Any]:
    """Write a 0600 atomic even-sequence HUD snapshot without SIGWINCH terminal redraws."""
    if type(seq) is not int or seq < 0:
        raise ValueError("seq must be a non-negative int")
    clean_payload = _sanitize_telemetry(payload)
    even_seq = seq if (seq % 2 == 0) else (seq + 1)
    doc = {
        "seq": even_seq,
        "sigwinch_emitted": False,
        "status_color": classify_hud_status_color(
            dialog_lufs=_parse_metric_float(clean_payload, "dialog_lufs"),
            crest_db=_parse_metric_float(clean_payload, "crest_db"),
            plosive_clips=_parse_metric_int(clean_payload, "plosive_clips"),
        ),
        "telemetry": clean_payload,
    }
    encoded = (json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    if len(encoded) > MAX_MTLS_VOICE_FRAME_BYTES:
        raise ValueError(f"HUD snapshot exceeds {MAX_MTLS_VOICE_FRAME_BYTES} UTF-8 bytes")

    target = Path(target_path)
    if not target.name or target.name in (".", "..") or "\x00" in str(target):
        raise ValueError("invalid target_path")

    if _io._USE_DIRFD_WALK:
        dir_fd = _open_or_create_dir_nofollow(target.parent)
        try:
            try:
                leaf_st = os.stat(target.name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                leaf_st = None
            if leaf_st is not None and stat.S_ISLNK(leaf_st.st_mode):
                raise ValueError("symlink target refused")
            tmp_leaf = f".hud-{secrets.token_hex(8)}.tmp"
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
            raise ValueError("symlink target refused")
        parent_abs.mkdir(parents=True, exist_ok=True)
        if _io.has_symlink_ancestor(parent_abs) or _io.is_link_or_junction(parent_abs / target.name):
            raise ValueError("symlink target refused")
        fd, tmp_name = tempfile.mkstemp(prefix=".hud-", dir=str(parent_abs))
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
                raise ValueError("symlink target refused")
            os.replace(tmp_name, parent_abs / target.name)
        finally:
            if fd_owned:
                os.close(fd)
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
    return doc
