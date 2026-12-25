#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only seqlock probe for ReadKnit CLI/MCP & ChaosBrain corpus HUD badges."""
from __future__ import annotations

import argparse, errno, json, os, stat, sys
from pathlib import Path
from typing import Any

REQUIRED_INTS = (
    "seq", "pages_saved", "pages_total", "deps_hydrated",
    "deps_total", "quarantined_items", "spdx_blocked_items", "ssrf_blocked_items",
)
VALID_MCP_MODES = frozenset({"disabled", "readonly_file", "chrome_socket"})
MAX_SNAPSHOT_BYTES = 65536
MAX_SEQLOCK_ATTEMPTS = 5
BADGE_GREEN = "GREEN_CORPUS_READY"
BADGE_BLUE = "BLUE_STREAMING_READABLE"
BADGE_AMBER = "AMBER_QUARANTINE_PENDING"
BADGE_RED = "RED_SPDX_OR_SSRF_BLOCKED"
BADGE_IDLE = "IDLE_CORPUS_EMPTY"


class CorpusProbeError(ValueError):
    """Raised when a snapshot violates safety or schema invariants."""


def _validate(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise CorpusProbeError("snapshot must be a JSON object")
    for k in REQUIRED_INTS:
        v = data.get(k)
        if type(v) is not int or v < 0:
            raise CorpusProbeError(f"invalid {k}")
    tdm = data.get("tdm_reserved_items", 0)
    if type(tdm) is not int or tdm < 0:
        raise CorpusProbeError("invalid tdm_reserved_items")
    mcp_mode = data.get("mcp_mode", "readonly_file")
    if mcp_mode not in VALID_MCP_MODES:
        raise CorpusProbeError(f"invalid mcp_mode={mcp_mode!r}")
    if type(data.get("first_page_ready")) is not bool:
        raise CorpusProbeError("invalid first_page_ready")
    if data["seq"] % 2 != 0:
        raise CorpusProbeError(f"odd seq={data['seq']}")
    out = dict(data)
    out["tdm_reserved_items"] = tdm
    out["mcp_mode"] = mcp_mode
    return out


def _has_symlink_ancestor(path: Path) -> bool:
    cur = path if path.is_absolute() else (Path.cwd() / path)
    darwin_firmlinks = {Path("/var"), Path("/tmp"), Path("/etc")} if sys.platform == "darwin" else set()
    if cur.is_symlink():
        return True
    for anc in cur.parents:
        if anc in darwin_firmlinks:
            continue
        if anc.is_symlink():
            return True
    return False


def _read_regular_0600(path: Path) -> bytes:
    if _has_symlink_ancestor(path):
        raise CorpusProbeError("symlink refused")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise CorpusProbeError("symlink refused" if exc.errno == errno.ELOOP else f"open: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CorpusProbeError("non-regular file refused")
        if os.name != "nt":
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise CorpusProbeError("snapshot owner mismatch")
            if stat.S_IMODE(st.st_mode) != 0o600:
                raise CorpusProbeError(f"expected 0o600, got {oct(stat.S_IMODE(st.st_mode))}")
        if st.st_size > MAX_SNAPSHOT_BYTES:
            raise CorpusProbeError(f"snapshot exceeds {MAX_SNAPSHOT_BYTES} byte cap")
        out: list[bytes] = []
        total = 0
        while buf := os.read(fd, MAX_SNAPSHOT_BYTES - total + 1):
            total += len(buf)
            if total > MAX_SNAPSHOT_BYTES:
                raise CorpusProbeError(f"snapshot exceeds {MAX_SNAPSHOT_BYTES} byte cap")
            out.append(buf)
        return b"".join(out)
    finally:
        os.close(fd)


def read_corpus_seqlock(path: str | Path, *, max_attempts: int = MAX_SEQLOCK_ATTEMPTS) -> dict[str, Any]:
    if max_attempts < 1:
        raise CorpusProbeError("max_attempts must be >= 1")
    bounded = min(max_attempts, MAX_SEQLOCK_ATTEMPTS)
    target, err = Path(path), "seqlock retries exhausted"
    for _ in range(bounded):
        raw_a = _read_regular_0600(target)
        try:
            snap = _validate(json.loads(raw_a.decode("utf-8")))
        except (UnicodeDecodeError, json.JSONDecodeError, CorpusProbeError) as exc:
            err = str(exc)
            continue
        if _read_regular_0600(target) == raw_a:
            return snap
        err = "snapshot changed mid-read"
    raise CorpusProbeError(err)


def classify_hud_status(snapshot: dict[str, Any]) -> dict[str, Any]:
    s = _validate(snapshot)
    if s["spdx_blocked_items"] or s["ssrf_blocked_items"]:
        badge, color = BADGE_RED, "red"
        detail = f"spdx={s['spdx_blocked_items']} ssrf={s['ssrf_blocked_items']}"
    elif s["quarantined_items"] or s["tdm_reserved_items"]:
        badge, color = BADGE_AMBER, "amber"
        detail = f"quarantined={s['quarantined_items']} tdm={s['tdm_reserved_items']}"
    elif (
        s["first_page_ready"] and s["pages_total"] > 0
        and s["pages_saved"] >= s["pages_total"]
        and s["deps_hydrated"] >= s["deps_total"]
    ):
        badge, color = BADGE_GREEN, "green"
        detail = f"pages={s['pages_saved']}/{s['pages_total']} mcp={s['mcp_mode']}"
    elif not s["first_page_ready"] and s["pages_saved"] == 0 and s["pages_total"] == 0:
        badge, color = BADGE_IDLE, "gray"
        detail = f"pages=0/0 mcp={s['mcp_mode']}"
    else:
        badge, color = BADGE_BLUE, "blue"
        detail = f"pages={s['pages_saved']}/{s['pages_total']} mcp={s['mcp_mode']}"
    return {
        "badge": badge, "color": color, "seq": s["seq"], "mcp_mode": s["mcp_mode"],
        "line": f"[{color.upper()}] {badge} {detail}",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", required=True)
    args = ap.parse_args(argv)
    try:
        res = classify_hud_status(read_corpus_seqlock(args.snapshot))
    except CorpusProbeError as exc:
        print(json.dumps({"badge": BADGE_RED, "error": str(exc)}))
        return 2
    print(json.dumps(res, sort_keys=True))
    return 2 if res["badge"] == BADGE_RED else 0


if __name__ == "__main__":
    raise SystemExit(main())
