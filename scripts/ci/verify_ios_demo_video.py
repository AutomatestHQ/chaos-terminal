#!/usr/bin/env python3
"""Fail-closed post-capture validator and GIF renderer for iOS Simulator recordVideo output (#343)."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import pathlib
import subprocess
import sys
from dataclasses import dataclass

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
SUBPROCESS_TIMEOUT_SEC = 120


@dataclass(frozen=True)
class VideoProbeResult:
    codec_name: str
    width: int
    height: int
    duration_sec: float


def _parse_positive_float(raw: object) -> float | None:
    if raw is None:
        return None
    try:
        val = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val) or val <= 0.0:
        return None
    return val


def _run_cmd(argv: list[str], *, label: str) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SEC,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"{label} timed out after {SUBPROCESS_TIMEOUT_SEC}s") from exc
    if proc.returncode != 0:
        stderr = (proc.stderr or proc.stdout or "").strip()
        raise ValueError(f"{label} failed (exit={proc.returncode}): {stderr[:400]}")
    return proc


def probe_video(video_path: pathlib.Path) -> VideoProbeResult:
    if not video_path.is_file():
        raise ValueError(f"Captured video missing: {video_path}")
    raw_size = video_path.stat().st_size
    if raw_size < 10_000:
        raise ValueError(f"Captured video unexpectedly small ({raw_size} bytes): {video_path}")

    proc = _run_cmd(
        [
            "ffprobe",
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=codec_name,width,height,duration",
            "-show_entries",
            "format=duration",
            "-of",
            "json",
            str(video_path),
        ],
        label="ffprobe video inspection",
    )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"ffprobe returned invalid JSON: {exc}") from exc

    streams = payload.get("streams") or []
    if not streams or not isinstance(streams[0], dict):
        raise ValueError("Captured video contains no video stream")

    stream = streams[0]
    codec_name = str(stream.get("codec_name") or "").strip()
    if not codec_name:
        raise ValueError("Captured video stream has empty codec_name")

    try:
        width = int(stream.get("width") or 0)
        height = int(stream.get("height") or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Captured video has non-integer dimensions: {exc}") from exc

    fmt = payload.get("format") if isinstance(payload.get("format"), dict) else {}
    fmt_dur = _parse_positive_float(fmt.get("duration"))
    stream_dur = _parse_positive_float(stream.get("duration"))
    if fmt_dur is not None and stream_dur is not None:
        duration_sec = min(fmt_dur, stream_dur)
    else:
        duration_sec = stream_dur if stream_dur is not None else fmt_dur
    if duration_sec is None:
        raise ValueError("Captured video has zero or missing duration")

    return VideoProbeResult(
        codec_name=codec_name,
        width=width,
        height=height,
        duration_sec=duration_sec,
    )


def validate_video_and_render_gif(
    *,
    video_path: pathlib.Path,
    frames_dir: pathlib.Path,
    out_dir: pathlib.Path,
    min_duration_sec: float = 4.0,
    min_width: int = 300,
    min_height: int = 600,
    min_unique_frames: int = 5,
    min_frame_bytes: int = 10_000,
    fps: int = 4,
    max_gif_bytes: int = 1_572_864,
) -> dict[str, object]:
    if fps <= 0:
        raise ValueError(f"fps must be positive, got {fps}")
    if min_unique_frames < 1:
        raise ValueError(f"min_unique_frames must be >= 1, got {min_unique_frames}")
    if not math.isfinite(min_duration_sec) or min_duration_sec <= 0.0:
        raise ValueError(f"min_duration_sec must be positive, got {min_duration_sec}")
    if min_width <= 0 or min_height <= 0:
        raise ValueError(f"min_width/min_height must be positive, got {min_width}x{min_height}")
    if min_frame_bytes < 0 or max_gif_bytes <= 0:
        raise ValueError(f"Invalid size bounds: min_frame_bytes={min_frame_bytes}, max_gif_bytes={max_gif_bytes}")

    probe = probe_video(video_path)
    if probe.duration_sec < min_duration_sec:
        raise ValueError(
            f"Captured video duration too short ({probe.duration_sec:.2f}s < {min_duration_sec:.2f}s)"
        )
    if probe.width < min_width or probe.height < min_height:
        raise ValueError(
            f"Captured video resolution too small ({probe.width}x{probe.height} < {min_width}x{min_height})"
        )
    if probe.height <= probe.width:
        raise ValueError(
            f"Expected portrait iPhone Simulator video (height > width), got {probe.width}x{probe.height}"
        )

    frames_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    for stale in frames_dir.glob("frame_*.png"):
        stale.unlink()

    _run_cmd(
        [
            "ffmpeg",
            "-y",
            "-v",
            "error",
            "-i",
            str(video_path),
            "-vf",
            f"fps={fps}",
            str(frames_dir / "frame_%04d.png"),
        ],
        label="ffmpeg frame extraction",
    )

    frame_paths = sorted(frames_dir.glob("frame_*.png"))
    if len(frame_paths) < min_unique_frames:
        raise ValueError(
            f"Expected >= {min_unique_frames} extracted frames, got {len(frame_paths)}"
        )

    digests: list[str] = []
    for fp in frame_paths:
        raw = fp.read_bytes()
        if len(raw) < min_frame_bytes:
            raise ValueError(
                f"Extracted frame {fp.name} unexpectedly small ({len(raw)} < {min_frame_bytes} bytes)"
            )
        if not raw.startswith(PNG_MAGIC):
            raise ValueError(f"Extracted frame {fp.name} is not a valid PNG")
        digests.append(hashlib.sha256(raw).hexdigest())

    unique_frames = len(set(digests))
    if unique_frames < min_unique_frames:
        raise ValueError(
            f"Expected animated demo with >= {min_unique_frames} distinct visual states, got {unique_frames}"
        )

    preview_src = frame_paths[1] if len(frame_paths) >= 2 else frame_paths[0]
    preview_out = out_dir / "ios-preview.png"
    _run_cmd(
        [
            "ffmpeg",
            "-y",
            "-v",
            "error",
            "-i",
            str(preview_src),
            "-vf",
            "scale=540:-1:flags=lanczos",
            "-frames:v",
            "1",
            str(preview_out),
        ],
        label="ffmpeg preview PNG render",
    )
    if not preview_out.is_file():
        raise ValueError(f"Generated preview PNG missing: {preview_out}")
    preview_raw = preview_out.read_bytes()
    if len(preview_raw) < 1_000 or not preview_raw.startswith(PNG_MAGIC):
        raise ValueError(f"Generated preview PNG invalid or too small ({len(preview_raw)} bytes): {preview_out}")
    preview_probe_proc = _run_cmd(
        [
            "ffprobe",
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=codec_name,width,height",
            "-of",
            "json",
            str(preview_out),
        ],
        label="ffprobe preview PNG verification",
    )
    try:
        preview_payload = json.loads(preview_probe_proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"ffprobe preview PNG returned invalid JSON: {exc}") from exc
    preview_streams = preview_payload.get("streams") or []
    if not preview_streams or preview_streams[0].get("codec_name") != "png":
        raise ValueError(f"Generated preview PNG failed codec validation: {preview_payload}")

    gif_out = out_dir / "ios-demo.gif"
    _encode_gif(frames_dir=frames_dir, gif_out=gif_out, fps=fps, width=360, max_colors=128)
    gif_bytes = gif_out.stat().st_size
    if gif_bytes > max_gif_bytes:
        _encode_gif(frames_dir=frames_dir, gif_out=gif_out, fps=fps, width=320, max_colors=96)
        gif_bytes = gif_out.stat().st_size

    if gif_bytes <= 0 or gif_bytes > max_gif_bytes:
        raise ValueError(f"Generated GIF size out of bounds: {gif_bytes} bytes (max {max_gif_bytes})")

    gif_probe_proc = _run_cmd(
        [
            "ffprobe",
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-count_frames",
            "-show_entries",
            "stream=codec_name,width,height,nb_read_frames",
            "-of",
            "json",
            str(gif_out),
        ],
        label="ffprobe GIF verification",
    )
    try:
        gif_payload = json.loads(gif_probe_proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"ffprobe GIF verification returned invalid JSON: {exc}") from exc
    gif_streams = gif_payload.get("streams") or []
    if not gif_streams or gif_streams[0].get("codec_name") != "gif":
        raise ValueError(f"Generated GIF failed codec validation: {gif_payload}")
    gif_frames = int(gif_streams[0].get("nb_read_frames") or 0)
    if gif_frames < min_unique_frames:
        raise ValueError(f"Generated GIF has too few frames ({gif_frames} < {min_unique_frames})")

    return {
        "codec": probe.codec_name,
        "width": probe.width,
        "height": probe.height,
        "duration_sec": round(probe.duration_sec, 3),
        "extracted_frames": len(frame_paths),
        "unique_frames": unique_frames,
        "preview_bytes": preview_out.stat().st_size,
        "gif_bytes": gif_bytes,
        "gif_frames": gif_frames,
    }


def _encode_gif(
    *,
    frames_dir: pathlib.Path,
    gif_out: pathlib.Path,
    fps: int,
    width: int,
    max_colors: int,
) -> None:
    vf = (
        f"scale={width}:-1:flags=lanczos,"
        f"split[s0][s1];"
        f"[s0]palettegen=max_colors={max_colors}:stats_mode=diff[p];"
        f"[s1][p]paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle"
    )
    _run_cmd(
        [
            "ffmpeg",
            "-y",
            "-v",
            "error",
            "-framerate",
            str(fps),
            "-i",
            str(frames_dir / "frame_%04d.png"),
            "-vf",
            vf,
            "-loop",
            "0",
            str(gif_out),
        ],
        label=f"ffmpeg GIF render ({width}px)",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail-closed validator and GIF converter for xcrun simctl io recordVideo captures."
    )
    parser.add_argument("--video", required=True, type=pathlib.Path)
    parser.add_argument("--frames-dir", required=True, type=pathlib.Path)
    parser.add_argument("--out-dir", required=True, type=pathlib.Path)
    parser.add_argument("--min-duration", type=float, default=4.0)
    parser.add_argument("--min-width", type=int, default=300)
    parser.add_argument("--min-height", type=int, default=600)
    parser.add_argument("--min-unique-frames", type=int, default=5)
    parser.add_argument("--min-frame-bytes", type=int, default=10_000)
    parser.add_argument("--fps", type=int, default=4)
    parser.add_argument("--max-gif-bytes", type=int, default=1_572_864)
    args = parser.parse_args(argv)

    try:
        summary = validate_video_and_render_gif(
            video_path=args.video,
            frames_dir=args.frames_dir,
            out_dir=args.out_dir,
            min_duration_sec=args.min_duration,
            min_width=args.min_width,
            min_height=args.min_height,
            min_unique_frames=args.min_unique_frames,
            min_frame_bytes=args.min_frame_bytes,
            fps=args.fps,
            max_gif_bytes=args.max_gif_bytes,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
