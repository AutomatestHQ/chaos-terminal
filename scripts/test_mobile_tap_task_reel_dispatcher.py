from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import _seqlock_probe_io as seqlock_io  # noqa: E402
from mobile_tap_task_reel_dispatcher import (  # noqa: E402
    FROZEN_VERSION_CODE,
    FROZEN_VERSION_NAME,
    MAX_MTLS_FRAME_BYTES,
    MobileTapTaskError,
    build_mtls_tap_task_frames,
    write_seqlock_render_hud,
)


class MobileTapTaskReelDispatcherTests(unittest.TestCase):
    def test_mtls_frames_stay_within_48kib_and_freeze_v435_baseline(self) -> None:
        reels = [
            {"reel_id": "r1", "sha256": "a" * 64, "notes": "x" * 20_000},
            {"reel_id": "r2", "sha256": "b" * 64, "notes": "y" * 20_000},
            {"reel_id": "r3", "sha256": "c" * 64, "notes": "z" * 20_000},
        ]
        frames = build_mtls_tap_task_frames(
            session_id="mob-s1",
            topic_prompt="Explain mTLS 1.3 SPKI single-QR pairing in 45 seconds",
            reel_digests=reels,
        )
        self.assertGreaterEqual(len(frames), 2)
        joined_parts: list[str] = []
        expected_sha = None
        for idx, frame in enumerate(frames):
            self.assertLessEqual(len(frame), MAX_MTLS_FRAME_BYTES)
            obj = json.loads(frame.decode("utf-8"))
            self.assertEqual(obj["idx"], idx)
            self.assertEqual(obj["tot"], len(frames))
            expected_sha = obj["sha256"]
            joined_parts.append(obj["data"])
        reassembled = "".join(joined_parts).encode("utf-8")
        self.assertEqual(hashlib.sha256(reassembled).hexdigest(), expected_sha)
        self.assertEqual(FROZEN_VERSION_NAME, "4.3.5")
        self.assertEqual(FROZEN_VERSION_CODE, "31")

    def test_multibyte_utf8_and_json_escapes_round_trip_under_tight_cap(self) -> None:
        reels = [
            {"reel_id": "r1", "notes": ("عربي\\\"" + "\U0001F680") * 120},
            {"reel_id": "r2", "notes": "line1\nline2\\path\"quoted\"" * 80},
        ]
        frames = build_mtls_tap_task_frames(
            session_id="mob-utf8",
            topic_prompt="  مراجعة   فيديو  \n سريعة  ",
            reel_digests=reels,
            max_frame_bytes=600,
        )
        self.assertGreater(len(frames), 3)
        for frame in frames:
            self.assertLessEqual(len(frame), 600)
        decoded = [json.loads(f.decode("utf-8")) for f in frames]
        reassembled = "".join(d["data"] for d in decoded)
        self.assertEqual(hashlib.sha256(reassembled.encode("utf-8")).hexdigest(), decoded[0]["sha256"])
        payload = json.loads(reassembled)
        self.assertEqual(payload["topic_prompt"], "مراجعة فيديو سريعة")

    def test_rejects_invalid_inputs_and_non_finite_json(self) -> None:
        valid_reels = [{"reel_id": "r1"}, {"reel_id": "r2"}]
        with self.assertRaises(MobileTapTaskError):
            build_mtls_tap_task_frames(session_id="s1", topic_prompt="ok", reel_digests=[{"reel_id": "only1"}])
        with self.assertRaises(MobileTapTaskError):
            build_mtls_tap_task_frames(
                session_id="s1",
                topic_prompt="ok",
                reel_digests=[{"reel_id": "1"}, {"reel_id": "2"}, {"reel_id": "3"}, {"reel_id": "4"}],
            )
        with self.assertRaises(MobileTapTaskError):
            build_mtls_tap_task_frames(session_id="s1", topic_prompt="   ", reel_digests=valid_reels)
        with self.assertRaises(MobileTapTaskError):
            build_mtls_tap_task_frames(
                session_id="s1",
                topic_prompt="ok",
                reel_digests=[{"reel_id": "r1", "score": float("nan")}, {"reel_id": "r2"}],
            )
        with self.assertRaises(MobileTapTaskError):
            build_mtls_tap_task_frames(
                session_id="s1",
                topic_prompt="ok",
                reel_digests=valid_reels,
                max_frame_bytes=True,  # type: ignore[arg-type]
            )
        with self.assertRaises(MobileTapTaskError):
            build_mtls_tap_task_frames(
                session_id="s1\x00bad",
                topic_prompt="ok",
                reel_digests=valid_reels,
            )
        with self.assertRaises(MobileTapTaskError):
            build_mtls_tap_task_frames(
                session_id="s1",
                topic_prompt="a\x1c\u2028\x85b",
                reel_digests=valid_reels,
            )
        with self.assertRaises(MobileTapTaskError):
            build_mtls_tap_task_frames(
                session_id="s1",
                topic_prompt="ok",
                reel_digests=[{"id": "\x1b[31mFAKE\u202e\x00"}, {"id": "r2"}],
            )
        with self.assertRaises(MobileTapTaskError):
            build_mtls_tap_task_frames(
                session_id="s1",
                topic_prompt="ok",
                reel_digests=[{True: "v"}, {"id": "2"}],  # type: ignore[list-item]
            )
        with self.assertRaises(MobileTapTaskError):
            build_mtls_tap_task_frames(
                session_id="s1",
                topic_prompt="ok",
                reel_digests=[{"id": "\ud800"}, {"id": "r2"}],
            )

    def test_seqlock_hud_writes_0600_even_sequence_without_sigwinch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hud_file = Path(td) / "tap_task_hud.json"
            doc = write_seqlock_render_hud(
                hud_file,
                prev_even_seq=4,
                stage="style_card",
                status_key="ACTIVE",
                active_session=True,
            )
            self.assertEqual(doc["seq"], 6)
            self.assertEqual(doc["status_color"], "GREEN")
            self.assertEqual(doc["drawer_brightness"], "bright")
            self.assertEqual(doc["stage_progress"], "3/7")
            self.assertFalse(doc["sigwinch_emitted"])
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(hud_file.stat().st_mode), 0o600)
                snap = seqlock_io.read_seqlock_snapshot(hud_file)
                self.assertEqual(snap["seq"], 6)

            with self.assertRaises(MobileTapTaskError):
                write_seqlock_render_hud(
                    hud_file,
                    prev_even_seq=5,
                    stage="animate",
                    status_key="ACTIVE",
                    active_session=False,
                )
            with self.assertRaises(MobileTapTaskError):
                write_seqlock_render_hud(
                    hud_file,
                    prev_even_seq=True,  # type: ignore[arg-type]
                    stage="animate",
                    status_key="ACTIVE",
                    active_session=False,
                )
            with self.assertRaises(MobileTapTaskError):
                write_seqlock_render_hud(
                    hud_file,
                    prev_even_seq=6,
                    stage="unknown",
                    status_key="ACTIVE",
                    active_session=False,
                )
            with self.assertRaises(MobileTapTaskError):
                write_seqlock_render_hud(
                    hud_file,
                    prev_even_seq=10**70,
                    stage="ingest",
                    status_key="ACTIVE",
                    active_session=False,
                )

    @unittest.skipIf(os.name == "nt", "POSIX symlink test")
    def test_seqlock_hud_refuses_symlink_target_and_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            victim = Path(td) / "victim.json"
            victim.write_text("KEEP", encoding="utf-8")
            link = Path(td) / "hud.json"
            os.symlink(victim, link)
            with self.assertRaises(MobileTapTaskError):
                write_seqlock_render_hud(
                    link,
                    prev_even_seq=0,
                    stage="ingest",
                    status_key="QUEUED",
                    active_session=False,
                )
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")

            real_dir = Path(td) / "real"
            real_dir.mkdir(mode=0o700)
            sym_dir = Path(td) / "symdir"
            os.symlink(real_dir, sym_dir)
            with self.assertRaises(MobileTapTaskError):
                write_seqlock_render_hud(
                    sym_dir / "hud.json",
                    prev_even_seq=0,
                    stage="ingest",
                    status_key="IDLE",
                    active_session=False,
                )


if __name__ == "__main__":
    unittest.main()
