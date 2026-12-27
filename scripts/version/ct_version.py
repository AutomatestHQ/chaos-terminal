#!/usr/bin/env python3
"""CLI entry for ChaosTerminal commit-derived CalVer at scripts/version/ct_version.py."""

from __future__ import annotations

from pathlib import Path
import runpy
import sys

_IMPL = Path(__file__).resolve().parents[1] / "ct_version.py"


if __name__ == "__main__":
    sys.argv[0] = str(_IMPL)
    runpy.run_path(str(_IMPL), run_name="__main__")
