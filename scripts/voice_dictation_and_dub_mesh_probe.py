#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Non-blocking 0600 O_NOFOLLOW workstation voice/STT/dub mesh probe for ChaosTerminal.

Maps workstation speech/STT/dubbing daemon state into SIGWINCH-free 4-color mobile
HUD badges while keeping Android versionCode strictly frozen. Incorporates
clean-room lessons from VoiceStudio v0.6.3 (#4959 STT memory-free off switch &
0-model inactive truth check, #4960/#4957 mobile dub reconnect without restart or
120s timeout, and #4938 stale progress-mark detection).
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
import _seqlock_probe_io as _io  # noqa: E402

MAX_VRAM_MIB = 4740
MAX_SEQLOCK_LOADS = _io.MAX_SEQLOCK_LOADS
MAX_SNAPSHOT_BYTES = _io.DEFAULT_MAX_SNAPSHOT_BYTES
MAX_STALE_PROGRESS_S = 120.0
MAX_LABEL_CHARS = 128

BADGE_GREEN_VOICE_READY = "GREEN_VOICE_READY"
BADGE_GREEN_STT_PARKED = "GREEN_STT_PARKED"
BADGE_AMBER_DUB_RESUMABLE = "AMBER_DUB_RESUMABLE"
BADGE_RED_VOICE_QUARANTINED = "RED_VOICE_QUARANTINED"


@dataclass(frozen=True)
class VoiceMeshHudStatus:
    badge: str
    active_backend: str
    stt_state: str
    resumable_dub_job_id: str | None
    vram_used_mib: int
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "badge": self.badge,
            "active_backend": self.active_backend,
            "stt_state": self.stt_state,
            "resumable_dub_job_id": self.resumable_dub_job_id,
            "vram_used_mib": self.vram_used_mib,
            "reasons": list(self.reasons),
        }


def read_seqlock_json_0600(snapshot_path: Path) -> dict[str, Any]:
    """Read an even-sequence 0600 regular-file snapshot in <= 5 total non-blocking loads."""
    return _io.read_seqlock_snapshot(
        snapshot_path,
        max_bytes=MAX_SNAPSHOT_BYTES,
        max_loads=MAX_SEQLOCK_LOADS,
    )


def classify_voice_mesh_snapshot(snap: dict[str, Any]) -> VoiceMeshHudStatus:
    """Classify workstation voice/STT/dub telemetry into fail-closed 4-color HUD badges."""
    if not isinstance(snap, dict):
        return VoiceMeshHudStatus(
            badge=BADGE_RED_VOICE_QUARANTINED,
            active_backend="cpu",
            stt_state="inactive_memory_freed",
            resumable_dub_job_id=None,
            vram_used_mib=0,
            reasons=("INVALID_SNAPSHOT_SCHEMA",),
        )

    reasons: list[str] = []
    vram = _io.strict_int(snap, "vram_used_mib")
    if vram is None or vram < 0:
        reasons.append("INVALID_VRAM_USED_MIB")
        vram = 0

    raw_backend = snap.get("active_backend", "cpu")
    if (
        not isinstance(raw_backend, str)
        or not raw_backend.strip()
        or len(raw_backend) > MAX_LABEL_CHARS
        or _io.has_control_chars(raw_backend)
    ):
        reasons.append("INVALID_ACTIVE_BACKEND")
        backend = "cpu"
    else:
        backend = raw_backend.strip()

    stt_enabled = _io.strict_bool(snap, "stt_enabled")
    if stt_enabled is None:
        reasons.append("INVALID_STT_ENABLED")
        stt_enabled = False

    stt_models_installed = _io.strict_int(snap, "stt_models_installed")
    if stt_models_installed is None or stt_models_installed < 0:
        reasons.append("INVALID_STT_MODELS_INSTALLED")
        stt_models_installed = 0

    # Fail closed on missing or non-boolean security flags (matching inference_mesh_probe.py)
    mtls_spki_pinned = _io.strict_bool(snap, "mtls_spki_pinned")
    cleartext_lan_pin = _io.strict_bool(snap, "cleartext_lan_pin")
    wildcard_cors_tts = _io.strict_bool(snap, "wildcard_cors_tts")
    progress_age_s = _io.strict_float(snap, "inflight_progress_age_s")

    resumable_raw = snap.get("resumable_dub_job_id")
    resumable_id: str | None = None
    if resumable_raw is not None:
        if (
            not isinstance(resumable_raw, str)
            or not resumable_raw.strip()
            or len(resumable_raw) > MAX_LABEL_CHARS
            or _io.has_control_chars(resumable_raw)
        ):
            reasons.append("INVALID_RESUMABLE_DUB_JOB_ID")
        else:
            resumable_id = resumable_raw.strip()

    if cleartext_lan_pin is not False:
        reasons.append("CLEARTEXT_LAN_PIN_ACTIVE")
    if wildcard_cors_tts is not False:
        reasons.append("WILDCARD_CORS_TTS_ACTIVE")
    if mtls_spki_pinned is not True:
        reasons.append("MTLS_SPKI_PIN_MISSING")
    if vram > MAX_VRAM_MIB:
        reasons.append("SHARED_VRAM_CEILING_BREACHED")
    if stt_enabled and stt_models_installed <= 0:
        # #4959: never report STT as Ready/Available when 0 speech models are installed
        reasons.append("STT_ENABLED_WITH_ZERO_MODELS_4959")
    if progress_age_s is None or progress_age_s < 0.0:
        reasons.append("INVALID_PROGRESS_AGE_S")
    elif progress_age_s > MAX_STALE_PROGRESS_S:
        reasons.append("STALE_GENERATION_PROGRESS_MARK_4938")

    stt_state = "active" if (stt_enabled and stt_models_installed > 0) else "inactive_memory_freed"
    if reasons:
        return VoiceMeshHudStatus(
            badge=BADGE_RED_VOICE_QUARANTINED,
            active_backend=backend,
            stt_state=stt_state,
            resumable_dub_job_id=resumable_id,
            vram_used_mib=vram,
            reasons=tuple(reasons),
        )
    if resumable_id:
        return VoiceMeshHudStatus(
            badge=BADGE_AMBER_DUB_RESUMABLE,
            active_backend=backend,
            stt_state=stt_state,
            resumable_dub_job_id=resumable_id,
            vram_used_mib=vram,
            reasons=("MOBILE_DUB_RECONNECT_RESUME_READY_4960",),
        )
    if not stt_enabled:
        parked_reason = (
            "STT_OFF_MEMORY_FREED_MODELS_RETAINED_4959"
            if stt_models_installed > 0
            else "STT_OFF_MEMORY_FREED_NO_MODELS_4959"
        )
        return VoiceMeshHudStatus(
            badge=BADGE_GREEN_STT_PARKED,
            active_backend=backend,
            stt_state=stt_state,
            resumable_dub_job_id=None,
            vram_used_mib=vram,
            reasons=(parked_reason,),
        )
    return VoiceMeshHudStatus(
        badge=BADGE_GREEN_VOICE_READY,
        active_backend=backend,
        stt_state=stt_state,
        resumable_dub_job_id=None,
        vram_used_mib=vram,
        reasons=("VOICE_MESH_HEALTHY",),
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ChaosTerminal voice/STT/dub mesh HUD probe.")
    ap.add_argument("--snapshot", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        snap = read_seqlock_json_0600(args.snapshot)
        status = classify_voice_mesh_snapshot(snap)
    except (OSError, ValueError, RuntimeError, ArithmeticError) as exc:
        print(json.dumps({"badge": BADGE_RED_VOICE_QUARANTINED, "reasons": [str(exc)]}, ensure_ascii=True))
        return 2
    print(json.dumps(status.to_dict(), sort_keys=True, ensure_ascii=True))
    return 2 if status.badge == BADGE_RED_VOICE_QUARANTINED else 0


if __name__ == "__main__":
    raise SystemExit(main())
