#!/usr/bin/env python3
"""Unit and real ffmpeg/ffprobe E2E tests for scripts/ci/verify_ios_demo_video.py (#343)."""
from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
CI_DIR = SCRIPT_DIR / "ci"
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import verify_ios_demo_video as verifier  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parent
HAS_FFMPEG = bool(shutil.which("ffmpeg") and shutil.which("ffprobe"))


class VerifyIosDemoVideoWorkflowContractTests(unittest.TestCase):
    def test_workflow_uses_record_video_sigint_and_fail_closed_verifier(self) -> None:
        wf = (REPO_ROOT / ".github/workflows/ios-simulator-demo.yml").read_text(encoding="utf-8")
        self.assertIn("recordVideo", wf)
        self.assertIn("signal.SIGINT", wf)
        self.assertIn("signal.SIG_DFL", wf)
        self.assertIn("scripts/ci/verify_ios_demo_video.py", wf)
        self.assertNotIn("recordVideo --codec=h264 --force \"$RAW_MP4\" &", wf)
        self.assertNotIn('simctl", "io", udid, "screenshot"', wf)


@unittest.skipUnless(HAS_FFMPEG, "ffmpeg and ffprobe required for live video E2E tests")
class VerifyIosDemoVideoLiveFfmpegE2ETests(unittest.TestCase):
    def _render_mp4(self, out_mp4: pathlib.Path, *, width: int, height: int, duration_sec: int, animated: bool) -> None:
        if animated:
            src = f"testsrc2=size={width}x{height}:rate=10:duration={duration_sec}"
        else:
            src = f"color=c=#0F172A:s={width}x{height}:r=10:d={duration_sec}"

        cmd = [
            "ffmpeg",
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            src,
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            str(out_mp4),
        ]
        subprocess.run(cmd, check=True)

    def test_valid_animated_portrait_mp4_produces_preview_and_gif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mp4 = root / "demo.mp4"
            self._render_mp4(mp4, width=360, height=780, duration_sec=5, animated=True)
            summary = verifier.validate_video_and_render_gif(
                video_path=mp4,
                frames_dir=root / "frames",
                out_dir=root / "out",
                min_duration_sec=4.0,
                min_width=300,
                min_height=600,
                min_unique_frames=5,
                min_frame_bytes=10_000,
                fps=4,
                max_gif_bytes=1_572_864,
            )
            self.assertGreaterEqual(int(summary["unique_frames"]), 5)
            self.assertGreaterEqual(int(summary["gif_frames"]), 5)
            self.assertLessEqual(int(summary["gif_bytes"]), 1_572_864)
            self.assertTrue((root / "out" / "ios-preview.png").is_file())
            self.assertTrue((root / "out" / "ios-demo.gif").is_file())

    def test_static_video_fails_closed_under_unique_frames_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mp4 = root / "static.mp4"
            self._render_mp4(mp4, width=360, height=780, duration_sec=5, animated=False)
            with self.assertRaisesRegex(ValueError, "distinct visual states|unexpectedly small"):
                verifier.validate_video_and_render_gif(
                    video_path=mp4,
                    frames_dir=root / "frames",
                    out_dir=root / "out",
                    min_duration_sec=4.0,
                    min_width=300,
                    min_height=600,
                    min_unique_frames=5,
                    min_frame_bytes=500,
                    fps=4,
                )

    def test_corrupt_video_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            corrupt = root / "corrupt.mp4"
            corrupt.write_bytes(b"not-a-valid-mp4-payload" * 1000)
            with self.assertRaisesRegex(ValueError, "ffprobe"):
                verifier.validate_video_and_render_gif(
                    video_path=corrupt,
                    frames_dir=root / "frames",
                    out_dir=root / "out",
                )

    def test_landscape_or_tiny_resolution_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mp4 = root / "landscape.mp4"
            self._render_mp4(mp4, width=640, height=360, duration_sec=5, animated=True)
            with self.assertRaisesRegex(ValueError, "resolution too small|portrait"):
                verifier.validate_video_and_render_gif(
                    video_path=mp4,
                    frames_dir=root / "frames",
                    out_dir=root / "out",
                    min_duration_sec=4.0,
                    min_width=300,
                    min_height=600,
                    min_unique_frames=5,
                    min_frame_bytes=500,
                )

    def test_short_duration_missing_and_gif_budget_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            with self.assertRaisesRegex(ValueError, "missing"):
                verifier.validate_video_and_render_gif(
                    video_path=root / "does-not-exist.mp4",
                    frames_dir=root / "frames",
                    out_dir=root / "out",
                )

            tiny = root / "tiny.mp4"
            tiny.write_bytes(b"1234")
            with self.assertRaisesRegex(ValueError, "unexpectedly small"):
                verifier.validate_video_and_render_gif(
                    video_path=tiny,
                    frames_dir=root / "frames",
                    out_dir=root / "out",
                )

            short_mp4 = root / "short.mp4"
            self._render_mp4(short_mp4, width=360, height=780, duration_sec=2, animated=True)
            with self.assertRaisesRegex(ValueError, "duration too short"):
                verifier.validate_video_and_render_gif(
                    video_path=short_mp4,
                    frames_dir=root / "frames",
                    out_dir=root / "out",
                    min_duration_sec=4.0,
                    min_width=300,
                    min_height=600,
                    min_unique_frames=5,
                )

            valid_mp4 = root / "valid.mp4"
            self._render_mp4(valid_mp4, width=360, height=780, duration_sec=5, animated=True)
            with self.assertRaisesRegex(ValueError, "GIF size out of bounds"):
                verifier.validate_video_and_render_gif(
                    video_path=valid_mp4,
                    frames_dir=root / "frames",
                    out_dir=root / "out",
                    min_duration_sec=4.0,
                    min_width=300,
                    min_height=600,
                    min_unique_frames=5,
                    max_gif_bytes=1_024,
                )


if __name__ == "__main__":
    unittest.main()
