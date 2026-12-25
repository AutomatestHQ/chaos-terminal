# SPDX-License-Identifier: Apache-2.0
"""Deterministic unittest suite for voice_dictation_and_dub_mesh_probe ([VST-CT-E1])."""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))
import _seqlock_probe_io as io_mod
import voice_dictation_and_dub_mesh_probe as vmp
from test_seqlock_probe_io import fstat_with, write_0600


def _base_snap(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "seq": 4,
        "vram_used_mib": 1200,
        "active_backend": "vulkan",
        "stt_enabled": True,
        "stt_models_installed": 2,
        "mtls_spki_pinned": True,
        "cleartext_lan_pin": False,
        "wildcard_cors_tts": False,
        "inflight_progress_age_s": 0.0,
    }
    data.update(overrides)
    return data


class VoiceDictationAndDubMeshProbeTests(unittest.TestCase):
    def test_four_hud_badges_and_4959_4960_4938_contracts(self) -> None:
        # Missing security/telemetry fields MUST fail closed
        empty = vmp.classify_voice_mesh_snapshot({"seq": 2})
        self.assertEqual(empty.badge, vmp.BADGE_RED_VOICE_QUARANTINED)
        self.assertIn("MTLS_SPKI_PIN_MISSING", empty.reasons)
        self.assertIn("CLEARTEXT_LAN_PIN_ACTIVE", empty.reasons)
        self.assertIn("WILDCARD_CORS_TTS_ACTIVE", empty.reasons)
        self.assertIn("INVALID_VRAM_USED_MIB", empty.reasons)
        self.assertIn("INVALID_PROGRESS_AGE_S", empty.reasons)

        ready = vmp.classify_voice_mesh_snapshot(_base_snap(inflight_progress_age_s=120.0))
        self.assertEqual(ready.badge, vmp.BADGE_GREEN_VOICE_READY)

        parked = vmp.classify_voice_mesh_snapshot(_base_snap(vram_used_mib=945, stt_enabled=False, stt_models_installed=2))
        self.assertEqual(parked.badge, vmp.BADGE_GREEN_STT_PARKED)

        # #4959: disabled with 0 models is parked/inactive, NOT ready
        parked_zero = vmp.classify_voice_mesh_snapshot(_base_snap(vram_used_mib=945, stt_enabled=False, stt_models_installed=0))
        self.assertEqual(parked_zero.badge, vmp.BADGE_GREEN_STT_PARKED)
        self.assertEqual(parked_zero.stt_state, "inactive_memory_freed")

        resumable = vmp.classify_voice_mesh_snapshot(
            _base_snap(vram_used_mib=1600, stt_models_installed=1, resumable_dub_job_id="dub-ep-07")
        )
        self.assertEqual(resumable.badge, vmp.BADGE_AMBER_DUB_RESUMABLE)

        # Stale progress > 120s overrides resumable dub amber state
        stale = vmp.classify_voice_mesh_snapshot(
            _base_snap(resumable_dub_job_id="dub-ep-07", inflight_progress_age_s=120.1)
        )
        self.assertEqual(stale.badge, vmp.BADGE_RED_VOICE_QUARANTINED)
        self.assertIn("STALE_GENERATION_PROGRESS_MARK_4938", stale.reasons)

        quarantined = vmp.classify_voice_mesh_snapshot(
            _base_snap(
                vram_used_mib=5100,
                stt_enabled=True,
                stt_models_installed=0,
                cleartext_lan_pin=True,
                wildcard_cors_tts=True,
                mtls_spki_pinned=False,
                inflight_progress_age_s=305.0,
            )
        )
        self.assertEqual(quarantined.badge, vmp.BADGE_RED_VOICE_QUARANTINED)
        self.assertIn("CLEARTEXT_LAN_PIN_ACTIVE", quarantined.reasons)
        self.assertIn("WILDCARD_CORS_TTS_ACTIVE", quarantined.reasons)
        self.assertIn("MTLS_SPKI_PIN_MISSING", quarantined.reasons)
        self.assertIn("SHARED_VRAM_CEILING_BREACHED", quarantined.reasons)
        self.assertIn("STT_ENABLED_WITH_ZERO_MODELS_4959", quarantined.reasons)
        self.assertIn("STALE_GENERATION_PROGRESS_MARK_4938", quarantined.reasons)

        spoofed = vmp.classify_voice_mesh_snapshot(
            _base_snap(
                vram_used_mib=-1,
                active_backend="vulkan\x9b31m",
                stt_enabled="false",
                stt_models_installed=True,
                mtls_spki_pinned="false",
                cleartext_lan_pin=0,
                wildcard_cors_tts="no",
                inflight_progress_age_s=float("nan"),
                resumable_dub_job_id="dub\n01",
            )
        )
        self.assertEqual(spoofed.badge, vmp.BADGE_RED_VOICE_QUARANTINED)
        self.assertIn("MTLS_SPKI_PIN_MISSING", spoofed.reasons)
        self.assertIn("CLEARTEXT_LAN_PIN_ACTIVE", spoofed.reasons)
        self.assertIn("WILDCARD_CORS_TTS_ACTIVE", spoofed.reasons)
        self.assertIn("INVALID_VRAM_USED_MIB", spoofed.reasons)
        self.assertIn("INVALID_ACTIVE_BACKEND", spoofed.reasons)
        self.assertIn("INVALID_PROGRESS_AGE_S", spoofed.reasons)
        self.assertIn("INVALID_RESUMABLE_DUB_JOB_ID", spoofed.reasons)

        ws_job = vmp.classify_voice_mesh_snapshot(_base_snap(resumable_dub_job_id="   "))
        self.assertEqual(ws_job.badge, vmp.BADGE_RED_VOICE_QUARANTINED)
        self.assertIn("INVALID_RESUMABLE_DUB_JOB_ID", ws_job.reasons)

        bidi = vmp.classify_voice_mesh_snapshot(_base_snap(resumable_dub_job_id="dub\u202e01"))
        self.assertEqual(bidi.badge, vmp.BADGE_RED_VOICE_QUARANTINED)
        too_long = vmp.classify_voice_mesh_snapshot(_base_snap(active_backend="a" * 129))
        self.assertEqual(too_long.badge, vmp.BADGE_RED_VOICE_QUARANTINED)

    def test_0600_even_seqlock_cli_exit_codes_and_security_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = write_0600(
                Path(td) / "voice_seqlock.json",
                json.dumps(_base_snap(vram_used_mib=945, stt_enabled=False, stt_models_installed=1)),
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(vmp.main(["--snapshot", str(p)]), 0)
            self.assertEqual(json.loads(buf.getvalue())["badge"], vmp.BADGE_GREEN_STT_PARKED)

            write_0600(p, json.dumps(_base_snap()).replace('"inflight_progress_age_s": 0.0', '"inflight_progress_age_s": ' + ("9" * 400)))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(vmp.main(["--snapshot", str(p)]), 2)

            write_0600(p, json.dumps(_base_snap(seq=3)))
            with mock.patch.object(io_mod, "_read_regular_with_ident", wraps=io_mod._read_regular_with_ident) as spy:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(vmp.main(["--snapshot", str(p)]), 2)
                self.assertEqual(spy.call_count, vmp.MAX_SEQLOCK_LOADS)

            a = json.dumps(_base_snap(seq=2, vram_used_mib=945)).encode("utf-8")
            b = json.dumps(_base_snap(seq=4, vram_used_mib=945, stt_enabled=False, stt_models_installed=1)).encode("utf-8")
            with mock.patch.object(
                io_mod, "_read_regular_with_ident", side_effect=[(a, (1, 1)), (b, (1, 2)), (b, (1, 2))]
            ) as spy2:
                self.assertEqual(vmp.read_seqlock_json_0600(p)["seq"], 4)
                self.assertEqual(spy2.call_count, 3)

            write_0600(p, json.dumps(_base_snap(vram_used_mib=945, stt_enabled=False, stt_models_installed=1)))
            if os.name != "nt":
                real_fstat = os.fstat
                for bad_mode in (0o644, 0o640, 0o700, 0o400):
                    with mock.patch.object(os, "fstat", side_effect=lambda fd, m=bad_mode: fstat_with(real_fstat, fd, mode=m)):
                        with redirect_stdout(io.StringIO()):
                            self.assertEqual(vmp.main(["--snapshot", str(p)]), 2)
                with mock.patch.object(os, "fstat", side_effect=lambda fd: fstat_with(real_fstat, fd, nlink=2)):
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(vmp.main(["--snapshot", str(p)]), 2)
                if hasattr(os, "geteuid"):
                    with mock.patch.object(os, "geteuid", return_value=os.geteuid() + 1):
                        with redirect_stdout(io.StringIO()):
                            self.assertEqual(vmp.main(["--snapshot", str(p)]), 2)

            link = Path(td) / "sym.json"
            try:
                link.symlink_to(p)
            except OSError:
                if os.name != "nt":
                    raise
                return
            with redirect_stdout(io.StringIO()):
                self.assertEqual(vmp.main(["--snapshot", str(link)]), 2)
            link.unlink()
            link.symlink_to(Path(td) / "missing.json")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(vmp.main(["--snapshot", str(link)]), 2)
            link.unlink()
            real_sub = Path(td) / "real_sub"
            real_sub.mkdir()
            write_0600(real_sub / "voice.json", json.dumps(_base_snap(vram_used_mib=945)))
            link_sub = Path(td) / "link_sub"
            link_sub.symlink_to(real_sub, target_is_directory=True)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(vmp.main(["--snapshot", str(link_sub / "voice.json")]), 2)

            write_0600(p, json.dumps(_base_snap(seq=6, vram_used_mib=945, stt_enabled=True, stt_models_installed=0)))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(vmp.main(["--snapshot", str(p)]), 2)


if __name__ == "__main__":
    unittest.main()
