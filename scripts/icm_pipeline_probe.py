#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only ICM filesystem pipeline probe for ChaosTerminal (#ICM-CT-E1).

Inspects either:
  1. An ICM workspace directory (`stages/NN_*/CONTEXT.md`, `output/`, `check.md`
     first-line `pass` | `fail: <why>`, and <= 8,000-token step load health), or
  2. A 0600 O_NOFOLLOW even-`seq` seqlock snapshot JSON file (<= 5 total loads).

Always emits JSON for ChaosTerminal's 4-color mobile session HUD (`--status-json`
accepted for CLI compatibility) with zero SIGWINCH PTY resize events and CWE-59
symlink-safe bounded reads. Android `AndroidManifest.xml` stays strictly frozen.
"""
from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
import _seqlock_probe_io as _io  # noqa: E402

MAX_STEP_TOKENS = 8000
MAX_FILE_BYTES = 262144  # 256 KiB per CONTEXT.md / check.md
MAX_SNAPSHOT_BYTES = 65536
MAX_DETAIL_CHARS = 256
MAX_SEQLOCK_LOADS = _io.MAX_SEQLOCK_LOADS
CHARS_PER_TOKEN_EST = 4
STAGE_DIR_RE = re.compile(r"\A(\d{2})_([A-Za-z0-9._-]+)\Z")
CHECK_PASS_RE = re.compile(r"\Apass(?:[ \t]+(?!.*fail:).*)?\Z", re.IGNORECASE)
CHECK_FAIL_RE = re.compile(r"\Afail:[ \t]*(.*)\Z", re.IGNORECASE)
HUMAN_GATE_RE = re.compile(
    r"\b(?:human[_ -]?edit(?:[_ -]?gate)?|human[_ -]?gate|review[_ -]?required|awaiting[_ -]?approval)\b",
    re.IGNORECASE,
)

BADGE_GREEN = "GREEN_PIPELINE_PASS"
BADGE_BLUE = "BLUE_STAGE_IN_PROGRESS"
BADGE_AMBER = "AMBER_HUMAN_EDIT_GATE"
BADGE_RED = "RED_CHECK_FAILED"

IcmProbeError = _io.SeqlockProbeError
read_regular_bounded = _io.read_regular_bounded


@dataclass(frozen=True)
class StageProbeResult:
    stage_id: str
    has_context: bool
    has_output: bool
    output_count: int
    context_tokens_est: int
    within_token_budget: bool
    verdict: str  # "pass" | "fail" | "pending" | "gate"
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage_id": self.stage_id,
            "has_context": self.has_context,
            "has_output": self.has_output,
            "output_count": self.output_count,
            "context_tokens_est": self.context_tokens_est,
            "within_token_budget": self.within_token_budget,
            "verdict": self.verdict,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class IcmPipelineStatus:
    badge: str
    total_stages: int
    passed_stages: int
    failed_stages: int
    pending_stages: int
    human_gate_stages: int
    max_step_tokens_est: int
    token_budget_ok: bool
    seq: int | None
    reason: str
    stages: tuple[StageProbeResult, ...]

    def to_status_json(self) -> dict[str, Any]:
        return {
            "badge": self.badge,
            "total_stages": self.total_stages,
            "passed_stages": self.passed_stages,
            "failed_stages": self.failed_stages,
            "pending_stages": self.pending_stages,
            "human_gate_stages": self.human_gate_stages,
            "max_step_tokens_est": self.max_step_tokens_est,
            "token_budget_ok": self.token_budget_ok,
            "token_budget_limit": MAX_STEP_TOKENS,
            "seq": self.seq,
            "reason": self.reason,
            "stages": [s.to_dict() for s in self.stages],
        }


def estimate_tokens(text_or_bytes: str | bytes) -> int:
    """Conservative UTF-8 byte-based token estimate (~4 bytes/token, zero deps)."""
    nbytes = len(text_or_bytes) if isinstance(text_or_bytes, (bytes, bytearray)) else len(text_or_bytes.encode("utf-8"))
    return math.ceil(nbytes / CHARS_PER_TOKEN_EST) if nbytes else 0


def _decode_utf8_strict(raw: bytes, label: str) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise IcmProbeError(f"invalid UTF-8 in {label}: {exc}") from exc


def parse_check_verdict(text: str) -> tuple[str, str]:
    """Parse first non-empty line of check.md (`pass` | `fail: <why>`)."""
    cleaned = text.lstrip("\ufeff")
    for raw in cleaned.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.strip(" \t")
        if not line:
            continue
        if _io.has_control_chars(line):
            return "fail", "control characters in check.md verdict line"
        m_fail = CHECK_FAIL_RE.match(line)
        if m_fail:
            detail = m_fail.group(1).strip(" \t")[:MAX_DETAIL_CHARS]
            return "fail", detail or "unspecified failure"
        if CHECK_PASS_RE.match(line):
            return "pass", line[:MAX_DETAIL_CHARS]
        return "fail", f"malformed check.md verdict line: {line[:120]}"
    return "pending", "empty check.md"


def _classify_badge(
    stages: list[StageProbeResult],
    *,
    seq: int | None = None,
    explicit_human_gate: bool = False,
) -> IcmPipelineStatus:
    total = len(stages)
    passed = sum(1 for s in stages if s.verdict == "pass")
    failed = sum(1 for s in stages if s.verdict == "fail")
    pending = sum(1 for s in stages if s.verdict == "pending")
    gates = sum(1 for s in stages if s.verdict == "gate") + (1 if explicit_human_gate else 0)
    max_tokens = max((s.context_tokens_est for s in stages), default=0)
    budget_ok = all(s.within_token_budget for s in stages)

    if failed > 0:
        first_fail = next(s for s in stages if s.verdict == "fail")
        badge = BADGE_RED
        reason = f"stage {first_fail.stage_id} failed: {first_fail.detail}"
    elif not budget_ok:
        over = next(s for s in stages if not s.within_token_budget)
        badge = BADGE_RED
        reason = f"stage {over.stage_id} exceeds {MAX_STEP_TOKENS}-token load budget ({over.context_tokens_est})"
    elif gates > 0:
        badge = BADGE_AMBER
        reason = f"{gates} stage(s) awaiting human-edit gate"
    elif total == 0:
        badge = BADGE_BLUE
        reason = "no stages discovered"
    elif passed == total:
        badge = BADGE_GREEN
        reason = f"all {total} stage(s) passed within <= {MAX_STEP_TOKENS} tokens"
    else:
        badge = BADGE_BLUE
        reason = f"{passed}/{total} stage(s) passed, {pending} in progress"

    return IcmPipelineStatus(
        badge=badge,
        total_stages=total,
        passed_stages=passed,
        failed_stages=failed,
        pending_stages=pending,
        human_gate_stages=gates,
        max_step_tokens_est=max_tokens,
        token_budget_ok=budget_ok,
        seq=seq,
        reason=reason,
        stages=tuple(stages),
    )


def _lstat_opt(name: str, *, dir_fd: int | None, full_path: Path) -> os.stat_result | None:
    try:
        return os.lstat(name, dir_fd=dir_fd) if dir_fd is not None else os.lstat(full_path)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        raise IcmProbeError(f"lstat failed for {full_path}: {exc}") from exc


def _probe_stage_dir(sdir: Path, stage_fd: int | None) -> StageProbeResult:
    ctx_path = sdir / "CONTEXT.md"
    out_dir = sdir / "output"
    chk_path = sdir / "check.md"

    ctx_st = _lstat_opt("CONTEXT.md", dir_fd=stage_fd, full_path=ctx_path)
    if ctx_st is not None and stat.S_ISLNK(ctx_st.st_mode):
        raise IcmProbeError(f"symlink refused: {ctx_path}")
    has_context = ctx_st is not None
    ctx_bytes = b""
    ctx_text = ""
    if has_context:
        if stage_fd is not None:
            ctx_bytes = _io.read_regular_at_dirfd(
                stage_fd, "CONTEXT.md", str(ctx_path), reject_hardlink=True, max_bytes=MAX_FILE_BYTES
            )
        else:
            ctx_bytes = read_regular_bounded(ctx_path, reject_hardlink=True, max_bytes=MAX_FILE_BYTES)
        ctx_text = _decode_utf8_strict(ctx_bytes, str(ctx_path))
    ctx_tokens = estimate_tokens(ctx_bytes)
    within_budget = ctx_tokens <= MAX_STEP_TOKENS

    out_st = _lstat_opt("output", dir_fd=stage_fd, full_path=out_dir)
    if out_st is not None and stat.S_ISLNK(out_st.st_mode):
        raise IcmProbeError(f"symlink refused: {out_dir}")
    if out_st is not None and not stat.S_ISDIR(out_st.st_mode):
        raise IcmProbeError(f"non-directory output refused: {out_dir}")
    has_output = out_st is not None
    output_count = 0
    if has_output:
        if stage_fd is not None:
            out_fd = _io.open_child_dir_nofollow(stage_fd, "output", str(out_dir))
            try:
                with os.scandir(out_fd) as it:
                    for item in it:
                        ist = os.lstat(item.name, dir_fd=out_fd)
                        if stat.S_ISLNK(ist.st_mode):
                            raise IcmProbeError(f"symlink refused: {out_dir / item.name}")
                        if stat.S_ISREG(ist.st_mode):
                            output_count += 1
                        elif not stat.S_ISDIR(ist.st_mode):
                            raise IcmProbeError(f"non-regular output item refused: {out_dir / item.name}")
            finally:
                os.close(out_fd)
        else:
            if _io.is_link_or_junction(out_dir):
                raise IcmProbeError(f"symlink refused: {out_dir}")
            for item in out_dir.iterdir():
                ist = os.lstat(item)
                if stat.S_ISLNK(ist.st_mode) or _io.is_link_or_junction(item):
                    raise IcmProbeError(f"symlink refused: {item}")
                if stat.S_ISREG(ist.st_mode):
                    output_count += 1
                elif not stat.S_ISDIR(ist.st_mode):
                    raise IcmProbeError(f"non-regular output item refused: {item}")

    chk_st = _lstat_opt("check.md", dir_fd=stage_fd, full_path=chk_path)
    if chk_st is not None and stat.S_ISLNK(chk_st.st_mode):
        raise IcmProbeError(f"symlink refused: {chk_path}")
    if not has_context:
        verdict = "fail"
        detail = "missing CONTEXT.md"
    elif chk_st is not None:
        if stage_fd is not None:
            chk_bytes = _io.read_regular_at_dirfd(
                stage_fd, "check.md", str(chk_path), reject_hardlink=True, max_bytes=MAX_FILE_BYTES
            )
        else:
            chk_bytes = read_regular_bounded(chk_path, reject_hardlink=True, max_bytes=MAX_FILE_BYTES)
        verdict, detail = parse_check_verdict(_decode_utf8_strict(chk_bytes, str(chk_path)))
        if verdict == "pending" and HUMAN_GATE_RE.search(ctx_text) and output_count > 0:
            verdict = "gate"
            detail = "human edit gate declared in CONTEXT.md with output ready"
    elif HUMAN_GATE_RE.search(ctx_text) and output_count > 0:
        verdict = "gate"
        detail = "human edit gate declared in CONTEXT.md with output ready"
    else:
        verdict = "pending"
        detail = "awaiting check.md"

    return StageProbeResult(
        stage_id=sdir.name,
        has_context=has_context,
        has_output=has_output,
        output_count=output_count,
        context_tokens_est=ctx_tokens,
        within_token_budget=within_budget,
        verdict=verdict,
        detail=detail,
    )


def probe_workspace(workspace: Path) -> IcmPipelineStatus:
    """Inspect a disk-only ICM workspace (`stages/NN_*/`) with TOCTOU-safe dir_fd walks."""
    if _io._USE_DIRFD_WALK:
        ws_fd = _io.open_dir_nofollow(workspace)
        try:
            stages_root = workspace / "stages"
            stages_fd = _io.open_child_dir_nofollow(ws_fd, "stages", str(stages_root))
            try:
                names: list[str] = []
                with os.scandir(stages_fd) as it:
                    for entry in it:
                        if not STAGE_DIR_RE.fullmatch(entry.name):
                            continue
                        est = os.lstat(entry.name, dir_fd=stages_fd)
                        if stat.S_ISLNK(est.st_mode):
                            raise IcmProbeError(f"symlink refused: {stages_root / entry.name}")
                        if stat.S_ISDIR(est.st_mode):
                            names.append(entry.name)
                results: list[StageProbeResult] = []
                for name in sorted(names):
                    sdir = stages_root / name
                    stage_fd = _io.open_child_dir_nofollow(stages_fd, name, str(sdir))
                    try:
                        results.append(_probe_stage_dir(sdir, stage_fd))
                    finally:
                        os.close(stage_fd)
                return _classify_badge(results)
            finally:
                os.close(stages_fd)
        finally:
            os.close(ws_fd)

    if _io.has_symlink_ancestor(workspace):
        raise IcmProbeError(f"symlink refused: {workspace}")
    stages_root = workspace / "stages"
    if _io.has_symlink_ancestor(stages_root):
        raise IcmProbeError(f"symlink refused: {stages_root}")
    if not stages_root.is_dir():
        raise IcmProbeError(f"missing stages/ directory under {workspace}")
    stage_dirs: list[Path] = []
    for entry in sorted(stages_root.iterdir(), key=lambda p: p.name):
        if not STAGE_DIR_RE.fullmatch(entry.name):
            continue
        if _io.is_link_or_junction(entry):
            raise IcmProbeError(f"symlink refused: {entry}")
        if entry.is_dir():
            stage_dirs.append(entry)
    return _classify_badge([_probe_stage_dir(sdir, None) for sdir in stage_dirs])


def probe_seqlock_snapshot(snapshot_path: Path) -> IcmPipelineStatus:
    """Read a 0600 even-`seq` ICM pipeline seqlock snapshot in <= 5 total loads."""
    data = _io.read_seqlock_snapshot(
        snapshot_path,
        max_bytes=MAX_SNAPSHOT_BYTES,
        max_loads=MAX_SEQLOCK_LOADS,
    )
    seq = data["seq"]
    explicit_human_gate = _io.strict_bool(data, "human_gate_pending", False)
    if explicit_human_gate is None:
        raise IcmProbeError("snapshot 'human_gate_pending' must be a boolean")
    raw_stages = data.get("stages")
    if not isinstance(raw_stages, list):
        raise IcmProbeError("snapshot 'stages' must be a list")
    parsed: list[StageProbeResult] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_stages):
        if not isinstance(item, dict):
            raise IcmProbeError(f"stages[{idx}] must be an object")
        sid = item.get("stage_id")
        if not isinstance(sid, str) or not STAGE_DIR_RE.fullmatch(sid):
            raise IcmProbeError(f"invalid stage_id={sid!r}")
        if sid in seen_ids:
            raise IcmProbeError(f"duplicate stage_id={sid!r}")
        seen_ids.add(sid)
        tok = _io.strict_int(item, "context_tokens_est", 0)
        if tok is None or tok < 0:
            raise IcmProbeError(f"invalid context_tokens_est for {sid}")
        verdict = "pending" if "verdict" not in item else item["verdict"]
        if not isinstance(verdict, str) or verdict not in {"pass", "fail", "pending", "gate"}:
            raise IcmProbeError(f"invalid verdict={verdict!r} for {sid}")
        out_cnt = _io.strict_int(item, "output_count", 0)
        if out_cnt is None or out_cnt < 0:
            raise IcmProbeError(f"invalid output_count for {sid}")
        has_context = _io.strict_bool(item, "has_context", True)
        if has_context is None:
            raise IcmProbeError(f"invalid has_context for {sid}")
        has_output = _io.strict_bool(item, "has_output", out_cnt > 0)
        if has_output is None:
            raise IcmProbeError(f"invalid has_output for {sid}")
        raw_detail = item.get("detail", "")
        if not isinstance(raw_detail, str) or len(raw_detail) > MAX_DETAIL_CHARS or _io.has_control_chars(raw_detail):
            raise IcmProbeError(f"invalid detail for {sid}")
        if not has_context and verdict != "fail":
            verdict = "fail"
            raw_detail = "missing CONTEXT.md"
        parsed.append(
            StageProbeResult(
                stage_id=sid,
                has_context=has_context,
                has_output=has_output,
                output_count=out_cnt,
                context_tokens_est=tok,
                within_token_budget=tok <= MAX_STEP_TOKENS,
                verdict=verdict,
                detail=raw_detail,
            )
        )
    return _classify_badge(parsed, seq=seq, explicit_human_gate=explicit_human_gate)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ChaosTerminal ICM pipeline HUD probe (--status-json)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--workspace", type=Path, help="Path to an ICM workspace containing stages/NN_*/")
    group.add_argument("--snapshot", type=Path, help="Path to a 0600 even-seq seqlock JSON snapshot")
    parser.add_argument("--status-json", action="store_true", help="Emit JSON payload (default behavior)")
    args = parser.parse_args(argv)

    try:
        status = probe_workspace(args.workspace) if args.workspace else probe_seqlock_snapshot(args.snapshot)
    except (IcmProbeError, OSError, ValueError) as exc:
        print(json.dumps({"badge": BADGE_RED, "error": str(exc)}, ensure_ascii=True))
        return 1

    print(json.dumps(status.to_status_json(), ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
