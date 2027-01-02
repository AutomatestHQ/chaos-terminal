#!/usr/bin/env python3
"""Shift-left CI gate for mobile portrait cursor, fade-edge, and viewport policy."""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "protocol-core/src/main/java/io/shafthq/chaosterm/protocol/MobileCursorAndStripPolicy.java"
TEST = ROOT / "protocol-core/src/test/java/io/shafthq/chaosterm/protocol/MobileCursorAndStripPolicyTest.java"
ADR = ROOT / "docs/ADR-MOBILE-PORTRAIT-CURSOR-AND-VIEWPORT.md"
BRIDGE = ROOT / "chaos-server/src/main/resources/bridges/tmux_raw_bridge.py"
PII = [re.compile(r"\b[A-Za-z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook)\.com\b", re.I),
       re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")]

def run_checks() -> tuple[bool, list[dict[str, object]]]:
    pt = POLICY.read_text(encoding="utf-8") if POLICY.is_file() else ""
    tt = TEST.read_text(encoding="utf-8") if TEST.is_file() else ""
    at = ADR.read_text(encoding="utf-8") if ADR.is_file() else ""
    bt = BRIDGE.read_text(encoding="utf-8") if BRIDGE.is_file() else ""
    hits = [p.name for p, t in ((POLICY, pt), (TEST, tt), (ADR, at), (BRIDGE, bt)) for rx in PII if rx.search(t)]
    checks = [
        ("policy_exists", POLICY.is_file(), str(POLICY.relative_to(ROOT))),
        ("test_exists", TEST.is_file(), str(TEST.relative_to(ROOT))),
        ("adr_exists", ADR.is_file(), str(ADR.relative_to(ROOT))),
        ("cursor_consts", all(c in pt for c in ("= 0xFF", "= 0x61", "= 0x38")), "0xFF/0x61/0x38"),
        ("zero_android_dep", "import android." not in pt and "resolveCursorFocus(" in pt, "pure JDK-17"),
        ("64_state_test", "isEqualTo(64)" in tt and "computeProportionalEdgeFadeStrength" in tt, "64-state+fade"),
        ("tmux_cap_rules", all(k in bt for k in ("ensure_tmux_truecolor_overrides", "*:Tc", "*:RGB")),
         f"overrides={'ensure_tmux_truecolor_overrides' in bt}, tc={'*:Tc' in bt}, rgb={'*:RGB' in bt}"),
        ("zero_pii_hygiene", not hits, "clean" if not hits else ",".join(hits)),
    ]
    out = [{"check": k, "ok": ok, "detail": d} for k, ok, d in checks]
    return all(ok for _, ok, _ in checks), out

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    ok, checks = run_checks()
    if args.json:
        print(json.dumps({"passed": ok, "checks": checks}, indent=2))
    else:
        for c in checks:
            print(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['check']}: {c['detail']}")
        print(f"RESULT: {'PASS' if ok else 'FAIL'} ({sum(1 for c in checks if c['ok'])}/{len(checks)})")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
