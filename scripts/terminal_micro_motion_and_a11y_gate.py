"""Mobile terminal 4-act tactile micro-motion, drawer stagger, zero-SIGWINCH, and Android A11y gate.

Provenance: Clean-room Chaos Terminal v4.3.5 (versionCode=31) motion & accessibility validator.
Enforces <= 35ms/item (<= 160ms total) session-drawer stagger, zero SIGWINCH PTY resize thrash,
zero overshoot on firm error shake, post-settle transform:none, <= 48 KiB mTLS HUD frame budget,
and zero Sapphire on Chaos surfaces.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any

APP_VERSION_NAME = "4.3.5"
APP_VERSION_CODE = 31
MAX_DRAWER_ITEM_STAGGER_MS = 35
MAX_DRAWER_TOTAL_STAGGER_MS = 160
MAX_MTLS_HUD_FRAME_BYTES = 49_152
REDUCED_MOTION_MAX_FADE_MS = 80

_FORBIDDEN_SAPPHIRE_HEX = "#" + "00" + "5596"
BANNED_CHAOS_HEXES = frozenset({
    _FORBIDDEN_SAPPHIRE_HEX,
    "#0A6FBF",
    "#0060A8",
    "#06B6D4",
    "#00E5FF",
})


@dataclass(frozen=True)
class TerminalMotionSpec:
    event_kind: str
    item_count: int
    stagger_per_item_ms: int
    duration_ms: int
    overshoot_ratio: float
    sigwinch_count_during_transition: int
    settled_transform: str
    animator_duration_scale: float
    hud_payload_bytes: int
    palette_hexes: tuple[str, ...]


def _is_valid_int(value: object, *, min_value: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= min_value


def _is_valid_finite_non_negative(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        num = float(value)
    except OverflowError:
        return False
    return math.isfinite(num) and num >= 0.0


def _normalize_chaos_hex(raw: str) -> str:
    hx = raw.strip().upper()
    if len(hx) in (4, 5) and hx.startswith("#"):
        rgb = hx[1:4]
        if all(ch in "0123456789ABCDEF" for ch in rgb):
            return "#" + "".join(ch * 2 for ch in rgb)
    if len(hx) == 9 and hx.startswith("#") and all(ch in "0123456789ABCDEF" for ch in hx[1:]):
        return hx[:7]
    return hx


def compile_terminal_drawer_stagger(
    item_count: int,
    *,
    requested_item_stagger_ms: int = 30,
    animator_duration_scale: float = 1.0,
) -> tuple[int, int, int]:
    """Return (per_item_ms, total_stagger_ms, item_duration_ms) respecting Android ANIMATOR_DURATION_SCALE."""
    if not _is_valid_int(item_count, min_value=1):
        raise ValueError("item_count must be an integer >= 1")
    if not _is_valid_int(requested_item_stagger_ms, min_value=0):
        raise ValueError("requested_item_stagger_ms must be an integer >= 0")
    if not _is_valid_finite_non_negative(animator_duration_scale):
        raise ValueError("animator_duration_scale must be a finite number >= 0.0")
    scale = float(animator_duration_scale)
    if scale == 0.0:
        return (0, 0, REDUCED_MOTION_MAX_FADE_MS)
    steps = item_count - 1
    per_item = min(MAX_DRAWER_ITEM_STAGGER_MS, requested_item_stagger_ms)
    if steps > 0 and steps * per_item > MAX_DRAWER_TOTAL_STAGGER_MS:
        per_item = MAX_DRAWER_TOTAL_STAGGER_MS // steps
    total = steps * per_item
    dur = max(90, int(round(160 * min(1.5, scale))))
    return (per_item, total, dur)


def audit_terminal_micro_motion(spec: TerminalMotionSpec) -> list[str]:
    """Audit Chaos Terminal drawer/HUD micro-motion contract fail-closed."""
    findings: list[str] = []
    if (
        not isinstance(spec.event_kind, str)
        or not isinstance(spec.settled_transform, str)
        or not _is_valid_int(spec.item_count, min_value=1)
        or not _is_valid_int(spec.stagger_per_item_ms, min_value=0)
        or not _is_valid_int(spec.duration_ms, min_value=0)
        or not _is_valid_finite_non_negative(spec.overshoot_ratio)
        or not _is_valid_int(spec.sigwinch_count_during_transition, min_value=0)
        or not _is_valid_finite_non_negative(spec.animator_duration_scale)
        or not _is_valid_int(spec.hud_payload_bytes, min_value=0)
        or not isinstance(spec.palette_hexes, tuple)
    ):
        return ["INVALID_MOTION_SPEC_INPUT"]

    steps = spec.item_count - 1
    total_stagger = steps * spec.stagger_per_item_ms
    scale = float(spec.animator_duration_scale)
    overshoot = float(spec.overshoot_ratio)

    if scale == 0.0:
        if spec.stagger_per_item_ms > 0 or overshoot > 0.0 or spec.duration_ms > REDUCED_MOTION_MAX_FADE_MS:
            findings.append("ANDROID_ZERO_DURATION_SCALE_VIOLATION")
    else:
        if spec.stagger_per_item_ms > MAX_DRAWER_ITEM_STAGGER_MS or total_stagger > MAX_DRAWER_TOTAL_STAGGER_MS:
            findings.append("DRAWER_STAGGER_BUDGET_EXCEEDED")

    if spec.event_kind.strip().lower() == "error_shake" and overshoot > 0.0:
        findings.append("ERROR_SHAKE_OVERSHOOT_FORBIDDEN")
    if spec.sigwinch_count_during_transition > 0:
        findings.append("SIGWINCH_RESIZE_THRASH_DURING_ANIMATION")
    if spec.settled_transform.strip().lower() != "none":
        findings.append("PERSISTED_TRANSFORM_BREAKS_FIXED_HUD")
    if spec.hud_payload_bytes > MAX_MTLS_HUD_FRAME_BYTES:
        findings.append("MTLS_48KIB_FRAME_CAP_EXCEEDED")

    for hx in spec.palette_hexes:
        if not isinstance(hx, str):
            findings.append("INVALID_MOTION_SPEC_INPUT")
            break
        if _normalize_chaos_hex(hx) in BANNED_CHAOS_HEXES:
            findings.append("BANNED_SAPPHIRE_OR_LEGACY_HEX")
            break
    return findings


def build_status_key_motion_tokens(*, animator_duration_scale: float = 1.0) -> dict[str, dict[str, Any]]:
    """Build 4-color Caliber v2.0 status-key tactile feedback tokens without Sapphire."""
    if not _is_valid_finite_non_negative(animator_duration_scale):
        raise ValueError("animator_duration_scale must be a finite number >= 0.0")
    instant = float(animator_duration_scale) == 0.0
    return {
        "connected": {
            "hex": "#10B981",
            "duration_ms": 60 if instant else 150,
            "overshoot": 0.0,
            "property": "opacity" if instant else "transform,opacity",
            "settled_transform": "none",
        },
        "reconnecting": {
            "hex": "#F59E0B",
            "duration_ms": 80 if instant else 220,
            "overshoot": 0.0,
            "property": "opacity",
            "settled_transform": "none",
        },
        "error_shake": {
            "hex": "#C4162A",
            "duration_ms": 70 if instant else 280,
            "overshoot": 0.0,
            "property": "opacity" if instant else "transform",
            "settled_transform": "none",
        },
        "inactive_dimmed": {
            "hex": "#526378",
            "duration_ms": 60 if instant else 140,
            "overshoot": 0.0,
            "property": "opacity",
            "settled_transform": "none",
        },
    }
