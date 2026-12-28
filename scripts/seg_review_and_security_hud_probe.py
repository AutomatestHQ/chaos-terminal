# SPDX-License-Identifier: Apache-2.0
"""Clean-room Wave SEG mobile companion HUD seqlock probe for ChaosTerminal.

Projects Elephant-Goldfish review stages (5..9), Strix SARIF 2.1.0 PoC counts,
loopback viewer safety, and Agent-Reach channel diagnostics into Caliber v2.0
4-color mobile HUD badges with zero SIGWINCH PTY mutations.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping
from urllib.parse import urlsplit

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
import _seqlock_probe_io as _io  # noqa: E402

MAX_STATUS_BYTES = 65_536
MAX_SEQLOCK_RETRIES = _io.MAX_SEQLOCK_LOADS
MAX_BADGE_CHARS = 48
MAX_ALIAS_CHARS = 32
MAX_VIEWER_URL_CHARS = 2048

# Caliber Design System v2.0 (caliber-v1) 4-color semantic HUD palette (0% Sapphire)
CALIBER_HUD_PALETTE: Mapping[str, Mapping[str, str]] = {
    "GREEN": {"light": "#15803D", "dark": "#22C55E", "surface_dark": "#0F172A"},
    "AMBER": {"light": "#B45309", "dark": "#F59E0B", "surface_dark": "#0F172A"},
    "RED": {"light": "#C4162A", "dark": "#F43F5E", "surface_dark": "#0F172A"},
    "SLATE": {"light": "#526378", "dark": "#94A3B8", "surface_dark": "#0F172A"},
}

_BRAND_MANIFEST_PATH = Path(__file__).resolve().parent.parent / "docs" / "brand" / "brand-manifest.json"
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


def _load_banned_hex_tokens() -> frozenset[str]:
    raw = _io.read_regular_bounded(_BRAND_MANIFEST_PATH, max_bytes=32_768)
    manifest = json.loads(
        raw.decode("utf-8"),
        parse_constant=_io.reject_non_finite,
        object_pairs_hook=_io.no_duplicate_keys,
    )
    items = manifest.get("forbidden_hexes") if isinstance(manifest, dict) else None
    if (
        not isinstance(items, list)
        or not items
        or not all(isinstance(x, str) and _HEX_COLOR_RE.fullmatch(x) for x in items)
    ):
        raise RuntimeError("brand-manifest.json missing valid forbidden_hexes list")
    return frozenset(x.upper() for x in items)


BANNED_HEX_TOKENS = _load_banned_hex_tokens()

EGM_STAGE_SHORT: Mapping[str, str] = {
    "STAGE5_INITIAL_ZOOM_OUT": "S5:ZoomOut",
    "STAGE6_COMPREHENSION": "S6:Comprehend",
    "STAGE7_CRITIC": "S7:Critic",
    "STAGE8_INTERMEDIATE_ZOOM_OUT": "S8:ReZoom",
    "STAGE9_IMPLEMENTATION_READINESS": "S9:Ready",
}
_KNOWN_STAGES = frozenset({"IDLE", "PASSED", "READY", *EGM_STAGE_SHORT.keys()})

# 'localhost' is retained for compatibility with local developer viewers alongside IP literals.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_BRACKETED_LOOPBACK_RE = re.compile(r"^\[::1\](?::[0-9]{1,5})?$")
_DEPRECATED_ALIAS_RE = re.compile(r"[a-z]\d{2}(?:ultra|plus|fe|edge)?(?![a-z0-9])")
_KNOWN_CHANNEL_ALERT_STATUSES = frozenset({"PLATFORM_BLOCKED", "RATE_LIMITED", "BAD_INPUT", "NOT_FOUND", "AUTH_REQUIRED"})


class SeqlockProbeError(RuntimeError):
    """Raised when the companion --status-json snapshot violates safety invariants."""


@dataclass(frozen=True)
class MobileHudProjection:
    """SIGWINCH-free mobile drawer & HUD badge projection for paired phone."""

    device_alias: str
    color_key: str
    light_hex: str
    dark_hex: str
    badge_text: str
    alert_codes: tuple[str, ...]
    viewer_safe: bool
    channel_ok_ratio: str
    sigwinch_emitted: bool = False

    def __post_init__(self) -> None:
        if self.sigwinch_emitted is not False:
            raise ValueError("SIGWINCH emission is forbidden in MobileHudProjection")


def validate_viewer_bind(viewer_url: str | None) -> tuple[bool, str | None]:
    """Reject non-loopback viewer binds (e.g. 0.0.0.0 LAN exposure) without leaking tokens."""
    if viewer_url is None or viewer_url == "":
        return True, None
    if (
        not isinstance(viewer_url, str)
        or len(viewer_url) > MAX_VIEWER_URL_CHARS
        or viewer_url != viewer_url.strip()
        or "\\" in viewer_url
        or _io.has_control_chars(viewer_url)
    ):
        return False, "VIEWER_BIND_UNSAFE"
    try:
        parsed = urlsplit(viewer_url)
        port = parsed.port
    except ValueError:
        return False, "VIEWER_BIND_UNSAFE"
    if parsed.netloc.endswith(":") or (port is not None and port == 0):
        return False, "VIEWER_BIND_UNSAFE"
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, "VIEWER_BIND_UNSAFE"
    if parsed.username is not None or parsed.password is not None:
        return False, "VIEWER_BIND_UNSAFE"
    if ("[" in parsed.netloc or "]" in parsed.netloc) and not _BRACKETED_LOOPBACK_RE.fullmatch(parsed.netloc):
        return False, "VIEWER_BIND_UNSAFE"
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        return False, "VIEWER_BIND_UNSAFE"
    return True, None


def _map_io_error(exc: _io.SeqlockProbeError) -> SeqlockProbeError:
    msg = str(exc)
    if msg.startswith("open failed"):
        return SeqlockProbeError("OPEN_FAILED")
    if msg.startswith("expected 0o600 mode"):
        return SeqlockProbeError("PERMISSIONS_NOT_0600")
    if msg.startswith("non-regular file"):
        return SeqlockProbeError("NOT_REGULAR_FILE")
    if msg.startswith("file exceeds") or msg.startswith("file grew past"):
        return SeqlockProbeError("PAYLOAD_TOO_LARGE")
    if msg.startswith("snapshot owner mismatch"):
        return SeqlockProbeError("OWNER_MISMATCH")
    if msg.startswith("hardlinked file"):
        return SeqlockProbeError("HARDLINK_REFUSED")
    if msg.startswith("symlink refused"):
        return SeqlockProbeError("SYMLINK_REFUSED")
    return SeqlockProbeError(msg)


def _strict_nonneg_int(mapping: Mapping[str, Any], key: str) -> tuple[int, bool]:
    if key not in mapping:
        return 0, True
    val = mapping[key]
    if type(val) is not int or val < 0:
        return 0, False
    return val, True


def _fmt_count(value: int) -> str:
    return "999+" if value > 999 else str(value)


def read_seqlock_status_json(status_path: Path) -> Mapping[str, Any]:
    """Read a 0600 regular file with dir_fd/O_NOFOLLOW, inode check, and <= 5 seqlock loads."""
    try:
        target = Path(status_path)
    except (TypeError, ValueError) as exc:
        raise SeqlockProbeError("OPEN_FAILED") from exc

    prev_raw: bytes | None = None
    prev_ident: tuple[int, int] | None = None
    prev_seq: int | None = None
    prev_payload: dict[str, Any] | None = None
    last_error = "SEQLOCK_UNSTABLE"

    for _ in range(MAX_SEQLOCK_RETRIES):
        try:
            raw, ident = _io.read_regular_with_ident(
                target,
                require_mode_0600=True,
                max_bytes=MAX_STATUS_BYTES,
            )
        except _io.SeqlockProbeError as exc:
            raise _map_io_error(exc) from exc

        try:
            payload = json.loads(
                raw.decode("utf-8"),
                parse_constant=_io.reject_non_finite,
                parse_float=_io.parse_finite_float,
                parse_int=_io.parse_bounded_int,
                object_pairs_hook=_io.no_duplicate_keys,
            )
        except _io.SeqlockProbeError as exc:
            raise SeqlockProbeError(str(exc)) from exc
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            prev_raw = None
            prev_ident = None
            prev_seq = None
            prev_payload = None
            last_error = "JSON_TEAR_RETRY"
            continue
        except ValueError as exc:
            raise SeqlockProbeError(str(exc)) from exc

        if not isinstance(payload, dict):
            raise SeqlockProbeError("ROOT_NOT_OBJECT")

        seq_start = payload.get("seq_start")
        seq_end = payload.get("seq_end")
        if (
            type(seq_start) is not int
            or type(seq_end) is not int
            or seq_start < 0
            or seq_start != seq_end
            or (seq_start % 2) != 0
        ):
            prev_raw = None
            prev_ident = None
            prev_seq = None
            prev_payload = None
            last_error = "ODD_OR_MISMATCHED_SEQ"
            continue

        if (
            prev_raw is not None
            and raw == prev_raw
            and ident == prev_ident
            and seq_start == prev_seq
            and prev_payload is not None
        ):
            return prev_payload

        prev_raw = raw
        prev_ident = ident
        prev_seq = seq_start
        prev_payload = payload
        last_error = "SEQLOCK_TORN_DOUBLE_READ"

    raise SeqlockProbeError(last_error)


def project_mobile_hud(
    snapshot: Mapping[str, Any],
    *,
    device_alias: str = "phone",
) -> MobileHudProjection:
    """Map companion status JSON to a 4-color Caliber v2.0 mobile HUD state."""
    if (
        not isinstance(device_alias, str)
        or not device_alias.strip()
        or not device_alias.isascii()
        or _io.has_control_chars(device_alias)
    ):
        raise ValueError("Invalid device alias.")
    clean_alias = device_alias.strip()
    if len(clean_alias) > MAX_ALIAS_CHARS:
        raise ValueError("Device alias exceeds length cap.")
    if _DEPRECATED_ALIAS_RE.search(clean_alias.casefold()):
        raise ValueError("Use canonical device alias 'phone', never hardware model codes.")

    alerts: list[str] = []
    invalid_metrics = False
    if not isinstance(snapshot, Mapping):
        snapshot = {}
        invalid_metrics = True

    egm_raw = snapshot.get("egm_review")
    if egm_raw is None:
        egm: Mapping[str, Any] = {}
    elif isinstance(egm_raw, Mapping):
        egm = egm_raw
    else:
        egm = {}
        invalid_metrics = True

    stage_field = egm.get("stage")
    if stage_field is None:
        stage_raw = "IDLE"
    elif isinstance(stage_field, str) and not _io.has_control_chars(stage_field) and stage_field in _KNOWN_STAGES:
        stage_raw = stage_field
    else:
        stage_raw = "IDLE"
        invalid_metrics = True
    stage_label = EGM_STAGE_SHORT.get(stage_raw, "Ready" if stage_raw in {"PASSED", "READY"} else "Idle")

    blockers, ok_b = _strict_nonneg_int(egm, "blocker_count")
    majors, ok_m = _strict_nonneg_int(egm, "major_count")
    if not (ok_b and ok_m):
        invalid_metrics = True

    sarif_raw = snapshot.get("strix_sarif")
    if sarif_raw is None:
        sarif: Mapping[str, Any] = {}
    elif isinstance(sarif_raw, Mapping):
        sarif = sarif_raw
    else:
        sarif = {}
        invalid_metrics = True

    critical, ok_c = _strict_nonneg_int(sarif, "critical")
    high, ok_h = _strict_nonneg_int(sarif, "high")
    medium, ok_med = _strict_nonneg_int(sarif, "medium")
    if not (ok_c and ok_h and ok_med):
        invalid_metrics = True

    viewer_ok, viewer_err = validate_viewer_bind(sarif.get("viewer_url"))
    if not viewer_ok and viewer_err:
        alerts.append(viewer_err)

    channels_raw = snapshot.get("agent_reach_channels")
    if channels_raw is None:
        channels: list[Any] = []
    elif isinstance(channels_raw, list):
        channels = channels_raw
    else:
        channels = []
        invalid_metrics = True

    total_ch = len(channels)
    ok_ch = 0
    degraded_ch = 0
    for item in channels:
        if not isinstance(item, Mapping):
            degraded_ch += 1
            if "CH_UNKNOWN" not in alerts:
                alerts.append("CH_UNKNOWN")
            continue
        status_raw = item.get("status")
        status = status_raw if isinstance(status_raw, str) else "UNKNOWN"
        if status == "OK":
            ok_ch += 1
        else:
            degraded_ch += 1
            code = f"CH_{status}" if status in _KNOWN_CHANNEL_ALERT_STATUSES else "CH_UNKNOWN"
            if code not in alerts:
                alerts.append(code)

    if invalid_metrics:
        alerts.append("INVALID_HUD_METRICS")
    if blockers > 0:
        alerts.append("EGM_BLOCKER")
    if critical > 0 or high > 0:
        alerts.append("SARIF_HIGH_OR_CRITICAL")

    if invalid_metrics or not viewer_ok or blockers > 0 or critical > 0 or high > 0:
        color_key = "RED"
    elif majors > 0 or medium > 0 or degraded_ch > 0 or stage_raw in EGM_STAGE_SHORT:
        color_key = "AMBER"
    elif stage_raw in {"PASSED", "READY"}:
        color_key = "GREEN"
    else:
        color_key = "SLATE"

    ratio = f"{ok_ch}/{total_ch}" if total_ch else "0/0"
    if invalid_metrics:
        raw_badge = "ALERT InvalidMetrics"
    elif not viewer_ok:
        raw_badge = f"ALERT BindUnsafe B:{_fmt_count(blockers)} H:{_fmt_count(critical + high)}"
    elif color_key == "GREEN" and stage_raw in {"PASSED", "READY"}:
        raw_badge = f"Ready S9 OK Ch:{ratio}"
    else:
        raw_badge = f"{stage_label} B:{_fmt_count(blockers)} H:{_fmt_count(critical + high)} Ch:{ratio}"
    badge_text = raw_badge[:MAX_BADGE_CHARS]

    swatch = CALIBER_HUD_PALETTE[color_key]
    for hex_val in swatch.values():
        if hex_val.upper() in BANNED_HEX_TOKENS:
            raise AssertionError(f"Banned legacy palette token detected: {hex_val}")

    return MobileHudProjection(
        device_alias=clean_alias,
        color_key=color_key,
        light_hex=swatch["light"],
        dark_hex=swatch["dark"],
        badge_text=badge_text,
        alert_codes=tuple(alerts),
        viewer_safe=viewer_ok,
        channel_ok_ratio=ratio,
        sigwinch_emitted=False,
    )
