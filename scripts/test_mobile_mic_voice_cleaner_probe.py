# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_MOD_PATH = _ROOT / "scripts" / "mobile_mic_voice_cleaner_probe.py"
_SPEC = importlib.util.spec_from_file_location("mobile_mic_voice_cleaner_probe", _MOD_PATH)
assert _SPEC and _SPEC.loader
prb = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = prb
_SPEC.loader.exec_module(prb)


class MobileMicVoiceCleanerProbeTests(unittest.TestCase):
    def test_raw_mic_negotiation_blocks_voice_communication_agc(self) -> None:
        blocked = prb.negotiate_android_raw_mic_source(
            supports_unprocessed_property=True,
            requested_source=prb.ANDROID_SOURCE_VOICE_COMMUNICATION,
        )
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["error_code"], "OEM_AGC_SOURCE_FORBIDDEN")

        unproc = prb.negotiate_android_raw_mic_source(supports_unprocessed_property=True)
        self.assertTrue(unproc["ok"])
        self.assertEqual(unproc["source_name"], "UNPROCESSED")

        fallback = prb.negotiate_android_raw_mic_source(supports_unprocessed_property=False)
        self.assertEqual(fallback["source_name"], "VOICE_RECOGNITION")

        downgraded = prb.negotiate_android_raw_mic_source(
            supports_unprocessed_property=False,
            requested_source=prb.ANDROID_SOURCE_UNPROCESSED,
        )
        self.assertEqual(downgraded["source_name"], "VOICE_RECOGNITION")

        unsupported = prb.negotiate_android_raw_mic_source(
            supports_unprocessed_property=True,
            requested_source=1,
        )
        self.assertFalse(unsupported["ok"])
        self.assertEqual(unsupported["error_code"], "UNSUPPORTED_MIC_SOURCE")

        with self.assertRaises(ValueError):
            prb.negotiate_android_raw_mic_source(supports_unprocessed_property=1)  # type: ignore[arg-type]

    def test_mtls_chunking_and_bounds(self) -> None:
        pcm = b"\x10\x00" * 50_000  # 100,000 bytes
        chunks = prb.chunk_pcm_for_mtls(pcm)
        self.assertEqual(len(chunks), 3)
        self.assertEqual(b"".join(chunks), pcm)
        self.assertTrue(all(len(c) <= prb.MAX_MTLS_VOICE_FRAME_BYTES and len(c) % 2 == 0 for c in chunks))
        self.assertEqual(prb.chunk_pcm_for_mtls(b""), [])

        with self.assertRaises(ValueError):
            prb.chunk_pcm_for_mtls(b"\x01")
        with self.assertRaises(ValueError):
            prb.chunk_pcm_for_mtls(b"\x01\x02", max_payload_bytes=1)
        with self.assertRaises(ValueError):
            prb.chunk_pcm_for_mtls(b"\x01\x02", max_payload_bytes=prb.MAX_MTLS_VOICE_FRAME_BYTES)
        with self.assertRaises(ValueError):
            prb.chunk_pcm_for_mtls(b"\x01\x02", max_payload_bytes=True)  # type: ignore[arg-type]

    def test_status_color_classification_fails_closed(self) -> None:
        self.assertEqual(prb.classify_hud_status_color(dialog_lufs=-16.0, crest_db=13.0, plosive_clips=0), "green")
        self.assertEqual(prb.classify_hud_status_color(dialog_lufs=-14.5, crest_db=11.0, plosive_clips=0), "cyan")
        self.assertEqual(prb.classify_hud_status_color(dialog_lufs=-19.0, crest_db=13.0, plosive_clips=0), "amber")
        self.assertEqual(prb.classify_hud_status_color(dialog_lufs=-16.0, crest_db=13.0, plosive_clips=1), "amber")
        self.assertEqual(prb.classify_hud_status_color(dialog_lufs=-16.0, crest_db=7.5, plosive_clips=0), "red")
        self.assertEqual(prb.classify_hud_status_color(dialog_lufs=-16.0, crest_db=13.0, plosive_clips=3), "red")
        self.assertEqual(prb.classify_hud_status_color(dialog_lufs=float("nan"), crest_db=13.0, plosive_clips=0), "red")
        self.assertEqual(prb.classify_hud_status_color(dialog_lufs=-16.0, crest_db=float("inf"), plosive_clips=0), "red")
        self.assertEqual(prb.classify_hud_status_color(dialog_lufs=-16.0, crest_db=13.0, plosive_clips=-1), "red")
        self.assertEqual(prb.classify_hud_status_color(dialog_lufs=10**400, crest_db=13.0, plosive_clips=0), "red")

    def test_0600_seqlock_hud_snapshot_pii_scrub_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hud_file = Path(td) / "voice_hud.json"
            doc = prb.write_seqlock_hud_snapshot(
                hud_file,
                {
                    "dialog_lufs": -16.1,
                    "crest_db": 14.0,
                    "plosive_clips": 0,
                    "bwe_active": True,
                    "raw_transcript": "Secret phrase 12345",
                    "authorization_token": "tok_secret_99",
                    "raw_audio": bytearray(b"\x01\x02\x03\x04"),
                    "note": "Bearer tok_inline_88",
                },
                seq=7,
            )
            self.assertEqual(doc["seq"], 8)
            self.assertFalse(doc["sigwinch_emitted"])
            self.assertEqual(doc["status_color"], "green")
            disk_text = hud_file.read_text(encoding="utf-8")
            self.assertNotIn("Secret phrase", disk_text)
            self.assertNotIn("tok_secret_99", disk_text)
            self.assertNotIn("tok_inline_88", disk_text)
            parsed = json.loads(disk_text)
            self.assertEqual(parsed["telemetry"]["scrubbed_raw_transcript_chars"], len("Secret phrase 12345"))
            self.assertEqual(parsed["telemetry"]["scrubbed_raw_audio_chars"], 4)
            self.assertEqual(parsed["telemetry"]["scrubbed_note_chars"], len("Bearer tok_inline_88"))
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(hud_file.stat().st_mode), 0o600)

            empty_doc = prb.write_seqlock_hud_snapshot(hud_file, {}, seq=8)
            self.assertEqual(empty_doc["status_color"], "red")

            overflow_doc = prb.write_seqlock_hud_snapshot(
                hud_file,
                {"dialog_lufs": 10**400, "crest_db": 13.0, "plosive_clips": 0},
                seq=10,
            )
            self.assertEqual(overflow_doc["status_color"], "red")

            with self.assertRaises(ValueError):
                prb.write_seqlock_hud_snapshot(hud_file, {"dialog_lufs": -16.0}, seq=-1)
            with self.assertRaises(ValueError):
                prb.write_seqlock_hud_snapshot(hud_file, {"dialog_lufs": float("nan")}, seq=2)
            with self.assertRaises(ValueError):
                prb.write_seqlock_hud_snapshot(hud_file, {"note": "bad\x1b[31m"}, seq=2)

            if os.name != "nt":
                victim = Path(td) / "victim"
                victim.mkdir()
                sym_dir = Path(td) / "sym_to_victim"
                target = Path(td) / "real.json"
                target.write_text("{}", encoding="utf-8")
                link = Path(td) / "link.json"
                try:
                    os.symlink(target, link)
                    os.symlink(victim, sym_dir)
                except (OSError, NotImplementedError):
                    return
                with self.assertRaises(ValueError):
                    prb.write_seqlock_hud_snapshot(link, {"dialog_lufs": -16.0}, seq=2)
                with self.assertRaises(ValueError):
                    prb.write_seqlock_hud_snapshot(sym_dir / "new_sub" / "hud.json", {"dialog_lufs": -16.0}, seq=2)
                self.assertFalse((victim / "new_sub").exists())


if __name__ == "__main__":
    unittest.main()
