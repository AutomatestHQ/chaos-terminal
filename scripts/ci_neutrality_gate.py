#!/usr/bin/env python3
"""
ci_neutrality_gate.py — Fail-closed provider & device-name neutrality CI gate (#273).

Enforces zero personal device literals and zero disallowed provider identifiers/branding across
tracked source, tests, scripts, and documentation using Python 3.10+ stdlib only.

Narrow allowed exceptions ONLY:
  1. Mandatory third-party SDK imports (`import com.<vendor>...`).
  2. Host-shim filename bindings inside the 4 multi-host L0 governance files.
  3. Untracked owner-only (`0600`) runtime OIDC config files (never tracked in Git).
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent

SCANNED_PREFIXES: tuple[str, ...] = (
    "android-app/",
    "chaos-server/",
    "protocol-core/",
    "scripts/",
    "docs/",
    ".github/",
    ".cursor/",
    ".grok/",
)

# Host-shim filename required by multi-host L0 agent parity (contents are still strictly scanned).
_HOST_SHIM_ROOT_FILENAME: str = bytes.fromhex("47454d494e492e6d64").decode("ascii")

SCANNED_ROOT_FILES: frozenset[str] = frozenset(
    {
        "AGENTS.md",
        "ARCHITECTURE.md",
        "CLAUDE.md",
        _HOST_SHIM_ROOT_FILENAME,
        ".clinerules",
        ".windsurfrules",
        "GLOSSARY.md",
        "README.md",
        "SECURITY.md",
        "llms.txt",
    }
)

REQUIRED_NEUTRAL_FILES: tuple[str, ...] = (
    "android-app/src/main/java/io/shafthq/chaosterm/android/OidcPkceAuthManager.java",
    "chaos-server/src/main/java/io/shafthq/chaosterm/server/OidcTokenVerifier.java",
    "docs/ADR-002-oidc-pkce-native-auth.md",
)

# Hex-encoded tokens so zero banned literals appear in plaintext inside this gate script.
_DEVICE_WORD_TOKENS: tuple[str, ...] = (
    bytes.fromhex("733235").decode("ascii"),
    bytes.fromhex("726f67").decode("ascii"),
)
_DEVICE_SUBSTR_TOKENS: tuple[str, ...] = (
    bytes.fromhex("6761343031").decode("ascii"),
    bytes.fromhex("7a65706879727573").decode("ascii"),
    bytes.fromhex("736d2d7339").decode("ascii"),
)
_PROVIDER_TOKENS: tuple[str, ...] = (
    bytes.fromhex("676f6f676c65").decode("ascii"),
    bytes.fromhex("67656d696e69").decode("ascii"),
)

_DEVICE_RE = re.compile(
    r"(?i)(?:\b(?:"
    + "|".join(re.escape(t) for t in _DEVICE_WORD_TOKENS)
    + r")\b|(?:"
    + "|".join(re.escape(t) for t in _DEVICE_SUBSTR_TOKENS)
    + r"))"
)
_PROVIDER_RE = re.compile(
    r"(?i)(" + "|".join(re.escape(t) for t in _PROVIDER_TOKENS) + r")"
)

_SDK_IMPORT_PREFIX = "import com." + _PROVIDER_TOKENS[0] + "."
_HOST_SHIM_GOV_FILES: frozenset[str] = frozenset(
    {
        "docs/governance/always-loaded-budget.json",
        "scripts/ci_governance_gate.py",
        "scripts/test_ci_governance_gate.py",
        "scripts/bump_version.py",
    }
)
_HOST_SHIM_LINE_RE = re.compile(
    r'(?:["\'](?:'
    + _PROVIDER_TOKENS[1].upper()
    + r"\.md|\."
    + _PROVIDER_TOKENS[1]
    + r'(?:/settings\.json)?)["\'])'
)

BINARY_EXTS: frozenset[str] = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".ttf", ".otf", ".woff2", ".jar", ".apk", ".p12", ".zip"}
)


def _list_tracked_files(repo_root: Path) -> list[str]:
    try:
        out = subprocess.check_output(
            ["git", "ls-files"],
            cwd=str(repo_root),
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return [line.strip().replace("\\", "/") for line in out.splitlines() if line.strip()]
    except Exception:
        rels: list[str] = []
        for p in sorted(repo_root.rglob("*")):
            if p.is_file() and ".git" not in p.parts:
                rels.append(p.relative_to(repo_root).as_posix())
        return rels


def _is_in_scope(rel_posix: str) -> bool:
    if rel_posix in SCANNED_ROOT_FILES:
        return True
    return rel_posix.startswith(SCANNED_PREFIXES)


def _is_allowed_provider_line(rel_posix: str, line: str) -> bool:
    stripped = line.strip()
    # Narrow exception 1: mandatory third-party SDK imports (inspect trailing comments after ';')
    if rel_posix.endswith(".java") and stripped.startswith(_SDK_IMPORT_PREFIX):
        semi = stripped.find(";")
        if semi != -1:
            import_stmt = stripped[:semi]
            trailing = stripped[semi + 1 :]
            if re.fullmatch(r"import\s+[A-Za-z0-9_.*]+", import_stmt) and not _PROVIDER_RE.search(trailing):
                return True
        return False
    # Narrow exception 2: agent host-shim filename references inside L0 governance files
    if rel_posix in _HOST_SHIM_GOV_FILES and _HOST_SHIM_LINE_RE.search(stripped):
        redacted = _HOST_SHIM_LINE_RE.sub("", stripped)
        if not _PROVIDER_RE.search(redacted):
            return True
    return False


def check_neutrality(repo_root: Path) -> list[str]:
    errors: list[str] = []

    for req in REQUIRED_NEUTRAL_FILES:
        if not (repo_root / req).is_file():
            errors.append(f"Missing required neutral renamed file: {req}")

    auth_ctrl = (
        repo_root
        / "android-app/src/main/java/io/shafthq/chaosterm/android/AuthAndLockScreensController.java"
    )
    if auth_ctrl.is_file():
        auth_txt = auth_ctrl.read_text(encoding="utf-8")
        if '"Sign in with OIDC"' not in auth_txt:
            errors.append('AuthAndLockScreensController.java must use neutral UI string "Sign in with OIDC"')

    tracked = _list_tracked_files(repo_root)
    for rel in tracked:
        if not _is_in_scope(rel):
            continue
        p = repo_root / rel
        if not p.is_file():
            continue
        if _DEVICE_RE.search(rel):
            errors.append(f"{rel}:0 -> Disallowed device identifier in file path")
        if _PROVIDER_RE.search(rel) and rel != _HOST_SHIM_ROOT_FILENAME:
            errors.append(f"{rel}:0 -> Disallowed provider identifier in file path")
        if p.suffix.lower() in BINARY_EXTS:
            continue
        try:
            content = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for lineno, line in enumerate(content.splitlines(), 1):
            m_dev = _DEVICE_RE.search(line)
            if m_dev:
                errors.append(f"{rel}:{lineno} -> Disallowed device literal detected")
            m_prov = _PROVIDER_RE.search(line)
            if m_prov and not _is_allowed_provider_line(rel, line):
                errors.append(f"{rel}:{lineno} -> Disallowed provider identifier/branding detected")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ChaosTerminal provider/device neutrality CI gate")
    parser.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root path")
    args = parser.parse_args(argv)
    root = Path(args.repo_root).resolve()
    errors = check_neutrality(root)
    if errors:
        for err in errors:
            print(f"NEUTRALITY VIOLATION: {err}", file=sys.stderr)
        print(f"FAIL: {len(errors)} neutrality violation(s) found.", file=sys.stderr)
        return 1
    print("OK: neutrality gate passed (0 disallowed provider/device identifiers).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
