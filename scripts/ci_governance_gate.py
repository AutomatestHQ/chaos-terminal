#!/usr/bin/env python3
"""
ci_governance_gate.py — Unified Fast (<250ms) Mechanical Governance, Budget, Link, Ledger & Hygiene Gate.

Enforces all 5 repository governance sub-gates plus archive purity verification using
Python 3.10+ standard library only (zero external pip dependencies, RETRO-CARBON-16):
  1. `--check-agent-parity` : 10-host (`14`-file) L0/L1 parity, exact `GOVERNANCE-CONTRACT-SHA256`
                              stamp match, JSON/TOML config validity, and `forbidden_git_globs` firewall.
  2. `--check-budget`       : `docs/governance/always-loaded-budget.json` byte, line, token,
                              single-host L0 (`<= 4,480 B`), aggregate, and `<= 240 B/line` caps.
  3. `--check-links`        : Case-exact Markdown link & GFM `#heading` anchor verification,
                              zero orphan files in `docs/**`, zero ghost Java symbols, and live code
                              constant parity against `docs/governance/canonical-facts.json`.
  4. `--check-ledger`       : Invokes `scripts/retro_ledger.py verify` and `render --check`.
  5. `--check-hygiene`      : 40-char GitHub Action SHA pinning (workflows + composite actions),
                              salted SHA-256 hardware/personal-identifier denylist (zero banned tokens
                              stored in plaintext in Git!), forward & reverse-DNS OAuth leak detection,
                              PEM/PKCS#12/JKS secret scan, non-placeholder email & `/home/<user>` scan.
  6. `--check-archive PATH` : Verifies unsealed `.apk` / `.jar` / `.zip` deliverables contain zero
                              keystores, lock properties, runtime telemetry, or live OAuth schemes.
"""

from __future__ import annotations

import argparse
import ast
from concurrent.futures import Future, ThreadPoolExecutor
import fnmatch
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
from urllib.parse import unquote
import xml.etree.ElementTree as ET
import zipfile

try:
    import tomllib  # Python 3.11+ stdlib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 minimal fallback
    tomllib = None  # type: ignore[assignment]

STAMP_LINE_RE = re.compile(r"^<!--\s*GOVERNANCE-CONTRACT-SHA256:\s*([0-9a-f]{64})\s*-->$")

REQUIRED_AGENTS_H2_HEADINGS: tuple[str, ...] = (
    "## Identity & Naming Bridge",
    "## Module & Entry-Point Map",
    "## Canonical Commands",
    "## Non-Negotiable Invariants",
    "## Progressive L1/L2 Routing & Retrospectives",
)

PROSE_HOST_SHIMS: tuple[str, ...] = (
    "CLAUDE.md",
    "GEMINI.md",
    ".github/copilot-instructions.md",
    ".grok/instructions.md",
    ".cursor/rules/00-governance.mdc",
    ".clinerules",
    ".windsurfrules",
)

STRUCTURED_HOST_CONFIGS: tuple[str, ...] = (
    ".claude/settings.json",
    ".gemini/settings.json",
    ".grok/config.toml",
    ".codex/config.toml",
    ".opencode/opencode.json",
)

DEFAULT_FORBIDDEN_GIT_GLOBS: tuple[str, ...] = (
    ".chaosterm-secrets/**",
    "**/*.p12",
    "**/*.pfx",
    "**/*.jks",
    "**/*.keystore",
    "**/chaosterm-lock.properties",
    "lock-bundle*.json",
    "pairing.yaml",
    "devices.json",
)

KNOWN_GHOST_SYMBOLS: tuple[str, ...] = (
    "L2ArpMacGate",
    "MtlsContextFactory",
    "LeafSpkiPinningTrustManager",
    "PtyMultiplexer",
    "TmuxSessionBridge",
    "network_security_config.xml",
)

# Salted SHA-256 token digests: sha256("chaosterm-denylist-v1|" + lower_token).
# Stores ZERO banned hardware brand/model or personal handle strings in plaintext in Git.
DENYLIST_SALT = bytes.fromhex("726f677465726d2d64656e796c6973742d7631").decode("ascii")
_DENYLIST_BASE_HASHER = hashlib.sha256(f"{DENYLIST_SALT}|".encode("utf-8"))
SALTED_DENYLIST_SHA256: frozenset[str] = frozenset(
    {
        "062a3bedcbcde766e347d9585c73f66ff7d60547a62bd626d1d5fd3f1326f1b3",
        "0f11f775631748d23fede78ee8c8010bdec53b5a13a2d18fcf068b02343a037f",
        "328e8560b4ad5b13ad9440f02d09f11f5392e40410d6cd6baa69bc8e34541d62",
        "4bcc90737558f05101a183729e29d8c714bc424a111c9c4f2dd8f1084796335b",
        "68f6b92e0a0c6098f7cf4dc2591c3ded7906dd3f2c9fbeccecffe3e1d229a1d5",
        "714f476de5a25ef4764885409f72af2194643c2c7158179c7a8e3a8b1899c5d3",
        "7a96798106f87c04d803b5fa921a67d7e0cd59d2305a8bdec0afea8f6565b185",
        "7d082cd5ad1e86a323c12a0d14678883e10d669d95e67dbcfc58b7f78f9a3daa",
        "929ba4d142283d56f8f9722d80947548ebab90dc74272e218baab895b2914d6e",
        "a3daff3792c2c1983a1f48ed5483e40bb5dbabc17469a9d19256064da7797a92",
        "a9146ee545f8846833fbfa61743b15e64aef466052686a5a70b6e9e85dda18c6",
        "b71b784a5429fc33e9bf920453e49b8597a2d72c3b980ca543c32c805cb29967",
        "bb22cfd25204cbb945ef679bfb5336d29d96de894d4af5c52b79dbafc31c49a1",
        "e2f2c4d4f183908c9d75d9880c88ca92281392569f0e2d0226df79b25fd25ec0",
        "ecdb7208c46f39fd6de4197d8c7ca1b5b22ff0769b303bf01eb3d207917cdb7e",
        "fe0c73fc92f83c87e0d9230e336aa9a31edd9951a9e2b833c711cd9c8c0937ed",
    }
)

ALLOWED_PLACEHOLDER_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.edu",
        "invalid",
        "test.invalid",
        "localhost",
    }
)

ALLOWED_GENERIC_HOME_USERS: frozenset[str] = frozenset(
    {
        "user",
        "dev",
        "runner",
        "ubuntu",
        "debian",
        "alice",
        "bob",
        "test",
        "developer",
        "operator",
        "workstation",
    }
)

NON_EMAIL_FILE_EXTS: frozenset[str] = frozenset(
    {
        "md",
        "mdc",
        "java",
        "py",
        "sh",
        "json",
        "jsonl",
        "toml",
        "yml",
        "yaml",
        "xml",
        "txt",
        "svg",
        "properties",
        "jar",
        "apk",
        "zip",
    }
)

_ACTION_USES_RE = re.compile(r"^(?:-\s*)?uses:\s*([^\s#]+)")
_ACTION_SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
_PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_FORWARD_OAUTH_RE = re.compile(r"\b[0-9]{8,16}-[A-Za-z0-9_-]{8,48}\.apps\.[a-z0-9-]+\.com\b")
_REVERSE_OAUTH_RE = re.compile(r"\bcom\.[a-z0-9-]+\.apps\.[0-9]{8,16}-[A-Za-z0-9_-]{8,48}\b")
_EMAIL_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9/@._-])([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b")
_HOME_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])/home/([A-Za-z0-9._-]+)")
_MEDIA_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])/media/([A-Za-z0-9._-]+)/")
ANDROID_API29_FORBIDDEN_STDLIB_RE = re.compile(
    r"\.isBlank\s*\(|\.strip(?:Leading|Trailing)?\s*\("
    r"|\b(?:List|Set|Map)\.(?:of|copyOf|ofEntries)\s*\("
    r"|\bFiles\.(?:readString|writeString)\s*\("
    r"|\.repeat\s*\(|\.lines\s*\("
)
_UNICODE_CHARACTER_CLASS_RE = re.compile(r"\b(?:Pattern\s*\.\s*)?UNICODE_CHARACTER_CLASS\b")
_ICU_INLINE_U_FLAG_RE = re.compile(r"\(\?[idmsuxU-]*U[idmsuxU-]*[):]")
_JAVA_THREAD_SLEEP_RE = re.compile(r"\bThread\s*\.\s*sleep\s*\(")
_JAVA_COMMENT_OR_STRING_RE = re.compile(
    r'"""(?:\\[\s\S]|"(?!"")|[^\\"])*"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*[\s\S]*?\*/|//[^\n]*'
)
_MD_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_MD_H2_RE = re.compile(r"^ {0,3}##\s+")
_WORD_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
_HYPHEN_TOKEN_RE = re.compile(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+")
_CAMEL_SUBTOKEN_RE = re.compile(r"[A-Z]?[a-z]+[0-9]*|[A-Z]+(?=[A-Z][a-z]|[^A-Za-z0-9]|$)|[0-9]+[A-Za-z]+")


def _xml_local_name(tag: str) -> str:
    return tag.split("}", 1)[-1]


def _split_lines_lf(text: str) -> list[str]:
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _strip_java_comments_preserving_lines(source: str) -> str:
    """Strip /* ... */ and // ... comments and blank text blocks while preserving line count and string literals."""
    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith(("/*", "//")):
            return "\n" * tok.count("\n")
        if tok.startswith('"""'):
            return '""' + ("\n" * tok.count("\n"))
        return tok

    return _JAVA_COMMENT_OR_STRING_RE.sub(_repl, source)


def _strip_java_comments_and_strings_preserving_lines(source: str) -> str:
    """Blank comments, strings, char literals, and text blocks while preserving line count and token boundaries."""
    return _JAVA_COMMENT_OR_STRING_RE.sub(lambda m: " " + ("\n" * m.group(0).count("\n")), source)


def _scan_java_icu_u_violations(source: str) -> list[tuple[int, str]]:
    """Detect (?U)/inline U regex flag clusters in string literals and UNICODE_CHARACTER_CLASS in code."""
    hits: list[tuple[int, str]] = []
    pos = 0
    for m in _JAVA_COMMENT_OR_STRING_RE.finditer(source):
        code_chunk = source[pos:m.start()]
        for m_u in _UNICODE_CHARACTER_CLASS_RE.finditer(code_chunk):
            hits.append((source.count("\n", 0, pos + m_u.start()) + 1, m_u.group(0)))
        tok = m.group(0)
        if tok.startswith('"'):
            for m_flag in _ICU_INLINE_U_FLAG_RE.finditer(tok):
                j = m_flag.start() - 1
                bs_count = 0
                while j >= 0 and tok[j] == "\\":
                    bs_count += 1
                    j -= 1
                if bs_count % 4 == 0:
                    hits.append((source.count("\n", 0, m.start() + m_flag.start()) + 1, m_flag.group(0)))
        pos = m.end()
    tail = source[pos:]
    for m_u in _UNICODE_CHARACTER_CLASS_RE.finditer(tail):
        hits.append((source.count("\n", 0, pos + m_u.start()) + 1, m_u.group(0)))
    return hits


def _scan_python_time_sleep_violations(source: str) -> list[tuple[int, str]]:
    """AST-based scan for time.sleep( calls (including aliases) outside comments and strings."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [(exc.lineno or 1, f"Syntax error prevents zero-sleep AST scan: {exc.msg}")]

    time_aliases: set[str] = {"time"}
    sleep_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "time":
                    time_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "time":
            for alias in node.names:
                if alias.name == "sleep":
                    sleep_aliases.add(alias.asname or alias.name)

    hits: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "sleep"
            and isinstance(func.value, ast.Name)
            and func.value.id in time_aliases
        ):
            hits.append((node.lineno, f"Forbidden {func.value.id}.sleep( in Python test file"))
        elif isinstance(func, ast.Name) and func.id in sleep_aliases:
            hits.append((node.lineno, f"Forbidden time.sleep alias '{func.id}(' in Python test file"))
    hits.sort()
    return hits


def compute_agents_contract_sha256(agents_md_text: str) -> str:
    """Frozen cross-swimlane deterministic AGENTS.md contract hash (Section 2.1.1)."""
    lines: list[str] = []
    for raw_line in _split_lines_lf(agents_md_text):
        stripped = raw_line.rstrip(" \t")
        if STAMP_LINE_RE.match(stripped.strip()):
            continue
        lines.append(stripped)
    normalized = "\n".join(lines).strip("\n") + "\n"
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def hash_denylist_token(token: str, salt: str = DENYLIST_SALT) -> str:
    lowered = token.strip().lower().encode("utf-8")
    if salt == DENYLIST_SALT:
        h = _DENYLIST_BASE_HASHER.copy()
        h.update(lowered)
        return h.hexdigest()
    return hashlib.sha256(salt.encode("utf-8") + b"|" + lowered).hexdigest()


def _fast_hash_lower_token(lower_token: str) -> str:
    h = _DENYLIST_BASE_HASHER.copy()
    h.update(lower_token.encode("utf-8"))
    return h.hexdigest()


def _parse_toml_text(raw_text: str) -> dict[str, object]:
    if tomllib is not None:
        return tomllib.loads(raw_text)
    result: dict[str, object] = {}
    for raw_line in _split_lines_lf(raw_text):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("["):
            continue
        if "=" not in line:
            raise ValueError(f"Malformed TOML line: {raw_line!r}")
        k, v = line.split("=", 1)
        result[k.strip()] = json.loads(v.strip()) if v.strip().startswith(("[", '"')) else v.strip()
    return result


def list_repo_files(repo_root: Path) -> list[str]:
    """
    Return sorted repository-relative POSIX file paths for all tracked and untracked-non-ignored
    files currently present on disk.
    """
    git_entry = repo_root / ".git"
    if git_entry.exists():
        proc = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            unique = {
                p.strip()
                for p in _split_lines_lf(proc.stdout)
                if p.strip() and (repo_root / p.strip()).is_file()
            }
            return sorted(unique)

    skip_top = {".git", "target", "build", "dist", "__pycache__", ".idea", ".gradle"}
    discovered: list[str] = []
    for root, dirs, files in os.walk(repo_root):
        rel_root = Path(root).relative_to(repo_root)
        dirs[:] = [
            d
            for d in dirs
            if d not in skip_top and not (rel_root == Path("android-app") and d == "build")
        ]
        for fname in files:
            rel_posix = (rel_root / fname).as_posix()
            if rel_posix.startswith("./"):
                rel_posix = rel_posix[2:]
            discovered.append(rel_posix)
    return sorted(discovered)


def _load_canonical_forbidden_globs(repo_root: Path) -> tuple[str, ...]:
    facts_path = repo_root / "docs" / "governance" / "canonical-facts.json"
    if facts_path.is_file():
        try:
            data = json.loads(facts_path.read_text(encoding="utf-8"))
            globs = data.get("forbidden_git_globs")
            if isinstance(globs, list) and all(isinstance(g, str) and g for g in globs):
                return tuple(globs)
        except (OSError, json.JSONDecodeError):
            pass
    return DEFAULT_FORBIDDEN_GIT_GLOBS


def _matches_forbidden_glob(rel_posix: str, globs: tuple[str, ...]) -> bool:
    basename = Path(rel_posix).name
    for pat in globs:
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
                return True
        if pat.startswith("**/"):
            sub = pat[3:]
            if fnmatch.fnmatchcase(rel_posix, sub) or fnmatch.fnmatchcase(basename, sub):
                return True
        if fnmatch.fnmatchcase(rel_posix, pat) or fnmatch.fnmatchcase(basename, pat):
            return True
    return False


def _collect_nested_strings(obj: object) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_collect_nested_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_collect_nested_strings(item))
    return out


# ---------------------------------------------------------------------------
# Sub-Gate 1: --check-agent-parity
# ---------------------------------------------------------------------------
def check_agent_parity(repo_root: Path) -> list[str]:
    errors: list[str] = []
    agents_path = repo_root / "AGENTS.md"
    if not agents_path.is_file():
        return ["Missing canonical L0 governance file: AGENTS.md"]

    agents_text = agents_path.read_text(encoding="utf-8")
    expected_sha = compute_agents_contract_sha256(agents_text)

    agent_lines = {line.strip() for line in _split_lines_lf(agents_text)}
    for heading in REQUIRED_AGENTS_H2_HEADINGS:
        if heading not in agent_lines:
            errors.append(f"AGENTS.md missing required frozen H2 heading: {heading!r}")

    for lineno, line in enumerate(_split_lines_lf(agents_text), start=1):
        m = STAMP_LINE_RE.match(line.strip())
        if m and m.group(1) != expected_sha:
            errors.append(f"AGENTS.md:{lineno} embedded GOVERNANCE-CONTRACT-SHA256={m.group(1)} != {expected_sha}")

    for shim_rel in PROSE_HOST_SHIMS:
        shim_path = repo_root / shim_rel
        if not shim_path.is_file():
            errors.append(f"Missing L0 host shim: {shim_rel}")
            continue
        shim_text = shim_path.read_text(encoding="utf-8")
        stamps = [m.group(1) for line in _split_lines_lf(shim_text) if (m := STAMP_LINE_RE.match(line.strip()))]
        if not stamps:
            errors.append(f"{shim_rel} missing `<!-- GOVERNANCE-CONTRACT-SHA256: <64-hex> -->` stamp line")
        elif any(s != expected_sha for s in stamps):
            errors.append(f"{shim_rel} contract SHA mismatch: got {stamps[0]}, expected {expected_sha}")
        if "AGENTS.md" not in shim_text:
            errors.append(f"{shim_rel} must reference canonical `AGENTS.md`")

        if shim_rel == ".cursor/rules/00-governance.mdc":
            if not shim_text.startswith("---\n") and not shim_text.startswith("---\r\n"):
                errors.append(f"{shim_rel} must begin with MDC YAML frontmatter (`---`)")
            elif not re.search(r"(?m)^alwaysApply:\s*true\s*$", shim_text):
                errors.append(f"{shim_rel} frontmatter must declare `alwaysApply: true`")

    forbidden_globs = _load_canonical_forbidden_globs(repo_root)

    for cfg_rel in STRUCTURED_HOST_CONFIGS:
        cfg_path = repo_root / cfg_rel
        if not cfg_path.is_file():
            errors.append(f"Missing structured host config: {cfg_rel}")
            continue
        raw = cfg_path.read_text(encoding="utf-8")
        try:
            parsed = _parse_toml_text(raw) if cfg_rel.endswith(".toml") else json.loads(raw)
        except Exception as exc:
            errors.append(f"{cfg_rel} failed syntax parse: {exc}")
            continue
        if not isinstance(parsed, dict):
            errors.append(f"{cfg_rel} root must be an object/table")
            continue

        all_strings = _collect_nested_strings(parsed)
        if cfg_rel == ".claude/settings.json":
            perms = parsed.get("permissions")
            deny = perms.get("deny") if isinstance(perms, dict) else None
            if not isinstance(deny, list) or not all(isinstance(x, str) for x in deny):
                errors.append(".claude/settings.json must define `permissions.deny` string array")
            else:
                for glob_pat in forbidden_globs:
                    has_read = any(("Read" in entry and glob_pat in entry) for entry in deny)
                    has_edit = any((("Edit" in entry or "Write" in entry) and glob_pat in entry) for entry in deny)
                    if not (has_read and has_edit):
                        errors.append(
                            f".claude/settings.json `permissions.deny` missing Read/Edit deny coverage for {glob_pat!r}"
                        )
        else:
            if not any("AGENTS.md" in s for s in all_strings):
                errors.append(f"{cfg_rel} must bind canonical `AGENTS.md`")
            for glob_pat in forbidden_globs:
                if not any(glob_pat in s for s in all_strings):
                    errors.append(f"{cfg_rel} missing secret firewall glob {glob_pat!r}")

    llms_path = repo_root / "llms.txt"
    if not llms_path.is_file():
        errors.append("Missing L1 discovery sitemap: llms.txt")
    else:
        llms_text = llms_path.read_text(encoding="utf-8").lstrip("\ufeff")
        non_empty = [ln.strip() for ln in _split_lines_lf(llms_text) if ln.strip()]
        if not non_empty or not non_empty[0].startswith("# "):
            errors.append("llms.txt must start with an H1 `# <Title>` heading per llmstxt.org")
        if not any(ln.startswith("> ") for ln in non_empty):
            errors.append("llms.txt must contain a `> ` summary blockquote per llmstxt.org")
        if not any(ln.startswith("## ") for ln in non_empty):
            errors.append("llms.txt must contain at least one `## ` section heading")
        if "AGENTS.md" not in llms_text:
            errors.append("llms.txt must link to `AGENTS.md`")

    return errors


# ---------------------------------------------------------------------------
# Sub-Gate 2: --check-budget
# ---------------------------------------------------------------------------
def check_budget(repo_root: Path) -> list[str]:
    errors: list[str] = []
    budget_path = repo_root / "docs" / "governance" / "always-loaded-budget.json"
    if not budget_path.is_file():
        return ["Missing budget contract: docs/governance/always-loaded-budget.json"]

    try:
        spec = json.loads(budget_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"docs/governance/always-loaded-budget.json invalid JSON: {exc}"]

    if spec.get("schema_version") != "1.0":
        errors.append(f"Unsupported always-loaded-budget.json schema_version: {spec.get('schema_version')!r}")

    estimator = spec.get("token_estimator") or {}
    divisor = float(estimator.get("bytes_per_token_divisor", 3.8))
    max_line_bytes = int(estimator.get("disallow_minified_long_lines_over_bytes", 240))
    budgets = spec.get("budgets") or {}

    def _measure_file(rel_path: str) -> tuple[bytes, list[bytes]] | None:
        fpath = repo_root / rel_path
        if not fpath.is_file():
            errors.append(f"Budget-tracked file does not exist: {rel_path}")
            return None
        raw_bytes = fpath.read_bytes().replace(b"\r\n", b"\n")
        lines = raw_bytes.replace(b"\r", b"\n").split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        return raw_bytes, lines

    def _enforce_line_byte_cap(rel_path: str, lines: list[bytes]) -> None:
        for idx, raw_line in enumerate(lines, start=1):
            if len(raw_line) > max_line_bytes:
                errors.append(
                    f"{rel_path}:{idx} line length {len(raw_line)} B exceeds anti-minification cap {max_line_bytes} B"
                )

    aggregate_gov_bytes = 0
    canonical_bytes_len = 0

    canonical_cfg = budgets.get("canonical_l0") or {}
    canonical_rel = str(canonical_cfg.get("path", "AGENTS.md"))
    measured_l0 = _measure_file(canonical_rel)
    if measured_l0 is not None:
        raw_b, lines_b = measured_l0
        canonical_bytes_len = len(raw_b)
        aggregate_gov_bytes += canonical_bytes_len
        max_b = int(canonical_cfg.get("max_bytes", 4096))
        max_l = int(canonical_cfg.get("max_lines", 95))
        max_tok = int(canonical_cfg.get("max_estimated_tokens", 1080))
        est_tok = math.ceil(canonical_bytes_len / divisor) if canonical_bytes_len > 0 else 0
        if canonical_bytes_len > max_b:
            errors.append(f"{canonical_rel} size {canonical_bytes_len} B exceeds max_bytes {max_b} B")
        if len(lines_b) > max_l:
            errors.append(f"{canonical_rel} line count {len(lines_b)} exceeds max_lines {max_l}")
        if est_tok > max_tok:
            errors.append(f"{canonical_rel} estimated tokens {est_tok} exceeds max_estimated_tokens {max_tok}")
        _enforce_line_byte_cap(canonical_rel, lines_b)

    single_host_max = int(budgets.get("effective_single_host_l0_max_bytes", 4480))
    shims_cfg = budgets.get("host_shims_l0") or {}
    shim_max_b = int(shims_cfg.get("max_bytes_each", 384))
    shim_max_l = int(shims_cfg.get("max_lines_each", 14))
    for shim_rel in shims_cfg.get("files") or []:
        m = _measure_file(str(shim_rel))
        if m is None:
            continue
        raw_b, lines_b = m
        aggregate_gov_bytes += len(raw_b)
        if len(raw_b) > shim_max_b:
            errors.append(f"{shim_rel} size {len(raw_b)} B exceeds max_bytes_each {shim_max_b} B")
        if len(lines_b) > shim_max_l:
            errors.append(f"{shim_rel} line count {len(lines_b)} exceeds max_lines_each {shim_max_l}")
        if (canonical_bytes_len + len(raw_b)) > single_host_max:
            errors.append(
                f"Effective single-host L0 ({canonical_rel} + {shim_rel}) = {canonical_bytes_len + len(raw_b)} B "
                f"exceeds effective_single_host_l0_max_bytes {single_host_max} B"
            )
        _enforce_line_byte_cap(str(shim_rel), lines_b)

    configs_cfg = budgets.get("host_configs") or {}
    cfg_max_b = int(configs_cfg.get("max_bytes_each", 1024))
    for cfg_rel in configs_cfg.get("files") or []:
        m = _measure_file(str(cfg_rel))
        if m is None:
            continue
        raw_b, _ = m
        aggregate_gov_bytes += len(raw_b)
        if len(raw_b) > cfg_max_b:
            errors.append(f"{cfg_rel} size {len(raw_b)} B exceeds max_bytes_each {cfg_max_b} B")

    aggregate_max = int(budgets.get("aggregate_all_governance_files_max_bytes", 12288))
    if aggregate_gov_bytes > aggregate_max:
        errors.append(
            f"Aggregate L0 governance + host configs size {aggregate_gov_bytes} B exceeds "
            f"aggregate_all_governance_files_max_bytes {aggregate_max} B"
        )

    l1_cfg = budgets.get("l1_indexes") or {}
    l1_max_b = int(l1_cfg.get("max_bytes_each", 2560))
    for l1_rel in l1_cfg.get("files") or []:
        m = _measure_file(str(l1_rel))
        if m is None:
            continue
        raw_b, _ = m
        if len(raw_b) > l1_max_b:
            errors.append(f"{l1_rel} size {len(raw_b)} B exceeds L1 max_bytes_each {l1_max_b} B")

    return errors


# ---------------------------------------------------------------------------
# Sub-Gate 3: --check-links (Links, GFM Anchors, Orphans, Symbols & Facts)
# ---------------------------------------------------------------------------
def _path_exists_case_exact(repo_root: Path, target: Path) -> bool:
    try:
        rel = target.relative_to(repo_root)
    except ValueError:
        return False
    cur = repo_root
    for part in rel.parts:
        try:
            entries = os.listdir(cur)
        except OSError:
            return False
        if part not in entries:
            return False
        cur = cur / part
    return cur.exists()


def _lex_markdown(md_text: str, *, strip_comments: bool) -> str:
    """Single-pass Markdown lexer stripping fenced code blocks and optionally HTML comments."""
    out_lines: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    in_comment = False

    for line in md_text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not in_comment:
            m_fence = _MD_FENCE_RE.match(line)
            if m_fence:
                tok, rest = m_fence.group(1), m_fence.group(2)
                if fence_char is None:
                    if tok[0] == "~" or "`" not in rest:
                        fence_char = tok[0]
                        fence_len = len(tok)
                        out_lines.append("")
                        continue
                elif tok[0] == fence_char and len(tok) >= fence_len and not rest.strip(" \t"):
                    fence_char = None
                    fence_len = 0
                    out_lines.append("")
                    continue
        if fence_char is not None:
            out_lines.append("")
            continue
        if not strip_comments:
            out_lines.append(line)
            continue

        buf: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            if in_comment:
                end = line.find("-->", i)
                if end == -1:
                    break
                in_comment = False
                i = end + 3
                continue
            ch = line[i]
            if ch == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                tick_run = line[i:j]
                close = line.find(tick_run, j)
                while close != -1:
                    after = close + len(tick_run)
                    if after < n and line[after] == "`":
                        while after < n and line[after] == "`":
                            after += 1
                        close = line.find(tick_run, after)
                        continue
                    break
                if close == -1:
                    buf.append(tick_run)
                    i = j
                else:
                    end_span = close + len(tick_run)
                    buf.append(line[i:end_span])
                    i = end_span
                continue
            if ch == "<" and line.startswith("<!--", i):
                if line.startswith("<!-->", i):
                    i += 5
                    continue
                if line.startswith("<!--->", i):
                    i += 6
                    continue
                in_comment = True
                i += 4
                continue
            buf.append(ch)
            i += 1
        out_lines.append("".join(buf))
    return "\n".join(out_lines)


def _strip_fenced_code_blocks(md_text: str) -> str:
    return _lex_markdown(md_text, strip_comments=False)


def compute_gfm_anchors(md_text: str) -> set[str]:
    """Compute GitHub-Flavored Markdown heading slugs and explicit HTML `<a id/name=...>` anchors."""
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    cleaned = _strip_fenced_code_blocks(md_text)

    if "<" in cleaned:
        for m_html in re.finditer(
            r"""<(?:a|span|div|h[1-6])\b[^>]*\b(?:id|name)=["']([^"']+)["']""",
            cleaned,
            re.IGNORECASE,
        ):
            anchors.add(m_html.group(1).strip().lower())

    for line in cleaned.split("\n"):
        if "#" not in line:
            continue
        m_hdr = re.match(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not m_hdr:
            continue
        heading = m_hdr.group(1)
        heading = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading)
        heading = re.sub(r"<[^>]+>", "", heading)
        heading = heading.replace("`", "").replace("*", "")
        lowered = heading.strip().lower()
        slug_chars: list[str] = []
        for ch in lowered:
            if ch.isalnum() or ch in ("_", "-", " "):
                slug_chars.append("-" if ch == " " else ch)
        base_slug = "".join(slug_chars)
        if not base_slug:
            continue
        seen = counts.get(base_slug, 0)
        counts[base_slug] = seen + 1
        final_slug = base_slug if seen == 0 else f"{base_slug}-{seen}"
        anchors.add(final_slug)

    return anchors


def _extract_markdown_links(md_text: str) -> list[tuple[int, str]]:
    """Return `(lineno, raw_target)` for Markdown inline & reference links outside code blocks/spans."""
    results: list[tuple[int, str]] = []
    cleaned = _strip_fenced_code_blocks(md_text)
    inline_link_re = re.compile(r"!?\[[^\]]*\]\(\s*(?:<([^>\n]+)>|([^\s)\"']+))(?:\s+[\"'][^\"']*[\"'])?\s*\)")
    ref_def_re = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?([^\s>\"']+)>?")

    for lineno, raw_line in enumerate(cleaned.split("\n"), start=1):
        if "[" not in raw_line:
            continue
        line_no_code = re.sub(r"`+[^`]*`+", "", raw_line) if "`" in raw_line else raw_line
        for m in inline_link_re.finditer(line_no_code):
            target = (m.group(1) or m.group(2) or "").strip()
            if target:
                results.append((lineno, target))
        m_ref = ref_def_re.match(line_no_code)
        if m_ref:
            results.append((lineno, m_ref.group(1).strip()))
    return results


def _parse_java_int_constant(java_text: str, const_names: tuple[str, ...]) -> int | None:
    for name in const_names:
        m = re.search(rf"\b{re.escape(name)}\s*=\s*([0-9_*\s]+?)\s*[;L]", java_text)
        if m:
            expr = m.group(1).replace("_", "").strip()
            if re.fullmatch(r"[0-9]+(?:\s*\*\s*[0-9]+)*", expr):
                acc = 1
                for factor in expr.split("*"):
                    acc *= int(factor.strip())
                return acc
    return None


def _strip_html_comments_and_fences(md_text: str) -> str:
    return _lex_markdown(md_text, strip_comments=True)


def _extract_markdown_section(md_text: str, exact_heading: str) -> str | None:
    target = exact_heading.strip()
    lines = md_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if not _MD_H2_RE.match(line):
            continue
        normalized = re.sub(r"\s+#+\s*$", "", line.strip())
        if normalized == target:
            if start_idx is not None:
                raise ValueError(f"duplicate heading {target!r}")
            start_idx = idx
    if start_idx is None:
        return None
    end_idx = len(lines)
    for idx in range(start_idx + 1, len(lines)):
        if _MD_H2_RE.match(lines[idx]):
            end_idx = idx
            break
    return "\n".join(lines[start_idx:end_idx])


def _extract_markdown_intro(md_text: str) -> str:
    lines = md_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for idx, line in enumerate(lines):
        if _MD_H2_RE.match(line):
            return "\n".join(lines[:idx])
    return "\n".join(lines)


def _assert_singleton_value(
    errors: list[str],
    label: str,
    values: list[str],
    expected: str,
) -> None:
    if not values:
        errors.append(f"{label} (None) != canonical-facts expected ({expected!r})")
        return
    unique = sorted(set(values))
    if len(unique) != 1:
        errors.append(f"{label} has conflicting duplicate values {unique!r} != canonical-facts ({expected!r})")
        return
    if unique[0] != expected:
        errors.append(f"{label} ({unique[0]!r}) != canonical-facts ({expected!r})")


def _check_canonical_facts_parity(repo_root: Path) -> list[str]:
    errors: list[str] = []
    facts_path = repo_root / "docs" / "governance" / "canonical-facts.json"
    if not facts_path.is_file():
        return ["Missing canonical facts contract: docs/governance/canonical-facts.json"]

    try:
        facts = json.loads(facts_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"docs/governance/canonical-facts.json invalid JSON: {exc}"]

    if facts.get("schema_version") != "1.0":
        errors.append(f"Unsupported canonical-facts.json schema_version: {facts.get('schema_version')!r}")

    release_version = facts.get("release_version")
    version_code = facts.get("android_version_code")
    valid_release = (
        isinstance(release_version, str)
        and bool(release_version)
        and release_version == release_version.strip()
    )
    valid_vc = isinstance(version_code, int) and not isinstance(version_code, bool) and version_code > 0
    if not valid_release:
        errors.append("canonical-facts.json `release_version` must be a non-empty string without surrounding whitespace")
    if not valid_vc:
        errors.append("canonical-facts.json missing positive integer `android_version_code`")
    expected_ver = release_version if valid_release else ""
    expected_vc_str = str(version_code) if valid_vc else ""

    rel_hist = facts.get("release_history")
    if rel_hist is not None:
        if not isinstance(rel_hist, list) or not rel_hist:
            errors.append("canonical-facts.json `release_history` must be a non-empty list")
        else:
            prev_ver_tup: tuple[int, int, int] | None = None
            prev_vc_val: int | None = None
            for idx, entry in enumerate(rel_hist):
                if not isinstance(entry, dict):
                    errors.append(f"canonical-facts.json release_history[{idx}] must be an object")
                    continue
                ev = entry.get("version")
                evc = entry.get("android_version_code")
                m_sv = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", ev.strip()) if isinstance(ev, str) else None
                if m_sv is None:
                    errors.append(f"canonical-facts.json release_history[{idx}].version invalid semver: {ev!r}")
                    continue
                if not isinstance(evc, int) or isinstance(evc, bool) or evc <= 0:
                    errors.append(f"canonical-facts.json release_history[{idx}].android_version_code invalid: {evc!r}")
                    continue
                cur_tup = (int(m_sv.group(1)), int(m_sv.group(2)), int(m_sv.group(3)))
                if prev_ver_tup is not None and cur_tup <= prev_ver_tup:
                    errors.append(f"canonical-facts.json release_history[{idx}].version ({ev!r}) must strictly increase")
                if prev_vc_val is not None and evc <= prev_vc_val:
                    errors.append(f"canonical-facts.json release_history[{idx}].android_version_code ({evc}) must strictly increase")
                prev_ver_tup = cur_tup
                prev_vc_val = evc
            last_entry = rel_hist[-1]
            if isinstance(last_entry, dict):
                if valid_release and last_entry.get("version") != expected_ver:
                    errors.append(
                        f"canonical-facts.json release_history[-1].version ({last_entry.get('version')!r}) != release_version ({expected_ver!r})"
                    )
                if valid_vc and last_entry.get("android_version_code") != version_code:
                    errors.append(
                        f"canonical-facts.json release_history[-1].android_version_code ({last_entry.get('android_version_code')!r}) != android_version_code ({version_code!r})"
                    )

    skill_doc_path = repo_root / "skills" / "chaos-terminal" / "SKILL.md"
    if skill_doc_path.is_file() and valid_vc:
        sk_vcs = re.findall(r"`versionCode=(\d+)`", skill_doc_path.read_text(encoding="utf-8"))
        _assert_singleton_value(errors, "skills/chaos-terminal/SKILL.md versionCode", sk_vcs, expected_vc_str)

    bug_tpl_path = repo_root / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml"
    if bug_tpl_path.is_file() and valid_release and valid_vc:
        bt_matches = re.findall(
            r'placeholder:\s*"v([^"\s]+)\s+\(versionCode=(\d+)\)"',
            bug_tpl_path.read_text(encoding="utf-8"),
        )
        _assert_singleton_value(
            errors,
            ".github/ISSUE_TEMPLATE/bug_report.yml version placeholder",
            [f"{v}:{c}" for v, c in bt_matches],
            f"{expected_ver}:{expected_vc_str}",
        )

    manifest_path = repo_root / "android-app" / "src" / "main" / "AndroidManifest.xml"
    if not manifest_path.is_file():
        errors.append("Missing required version-parity file: android-app/src/main/AndroidManifest.xml")
    else:
        raw_manifest = manifest_path.read_text(encoding="utf-8")
        try:
            m_root = ET.fromstring(raw_manifest)
            ans = "{http://schemas.android.com/apk/res/android}"
            if m_root.attrib.get("package") != facts.get("android_package"):
                errors.append("canonical-facts.json `android_package` does not match AndroidManifest.xml")
            if valid_release and m_root.attrib.get(f"{ans}versionName") != expected_ver:
                errors.append(
                    f"AndroidManifest.xml versionName ({m_root.attrib.get(f'{ans}versionName')!r}) != canonical-facts release_version ({expected_ver!r})"
                )
            if valid_vc and m_root.attrib.get(f"{ans}versionCode") != expected_vc_str:
                errors.append(
                    f"AndroidManifest.xml versionCode ({m_root.attrib.get(f'{ans}versionCode')!r}) != canonical-facts android_version_code ({expected_vc_str!r})"
                )
            uses_sdks = m_root.findall("uses-sdk")
            if len(uses_sdks) != 1:
                errors.append(
                    f"AndroidManifest.xml must declare exactly one <uses-sdk> element (found {len(uses_sdks)})"
                )
            else:
                uses_sdk = uses_sdks[0]
                min_sdk = uses_sdk.attrib.get(f"{ans}minSdkVersion")
                target_sdk = uses_sdk.attrib.get(f"{ans}targetSdkVersion")
                if min_sdk != str(facts.get("android_min_sdk")):
                    errors.append("canonical-facts.json `android_min_sdk` does not match AndroidManifest.xml minSdkVersion")
                if target_sdk != str(facts.get("android_target_sdk")):
                    errors.append("canonical-facts.json `android_target_sdk` does not match AndroidManifest.xml targetSdkVersion")
        except ET.ParseError as exc:
            errors.append(f"AndroidManifest.xml invalid XML: {exc}")

    server_pom_path = repo_root / "chaos-server" / "pom.xml"
    if not server_pom_path.is_file():
        errors.append("Missing required version-parity file: chaos-server/pom.xml")
    else:
        raw_server_pom = server_pom_path.read_text(encoding="utf-8")
        try:
            sp_root = ET.fromstring(raw_server_pom)
            impl_versions: list[str] = []
            stack = [sp_root]
            while stack:
                node = stack.pop()
                local = _xml_local_name(node.tag)
                if local in ("profile", "pluginManagement"):
                    continue
                if local == "manifestEntries":
                    for child in node:
                        if _xml_local_name(child.tag) == "Implementation-Version":
                            impl_versions.append((child.text or "").strip())
                    continue
                stack.extend(reversed(list(node)))
            if valid_release:
                _assert_singleton_value(
                    errors, "chaos-server/pom.xml <Implementation-Version>", impl_versions, expected_ver
                )
        except ET.ParseError as exc:
            errors.append(f"chaos-server/pom.xml invalid XML: {exc}")

    retro_store_path = (
        repo_root / "android-app/src/main/java/io/shafthq/chaosterm/android/DiagnosticRetrospectiveStore.java"
    )
    if not retro_store_path.is_file():
        errors.append(
            "Missing required version-parity file: android-app/src/main/java/io/shafthq/chaosterm/android/DiagnosticRetrospectiveStore.java"
        )
    else:
        rs_txt = _strip_java_comments_preserving_lines(retro_store_path.read_text(encoding="utf-8"))
        fb_matches = re.findall(r'\bstatic\s+final\s+String\s+FALLBACK_APP_VERSION_NAME\s*=\s*"([^"]+)"\s*;', rs_txt)
        if valid_release:
            _assert_singleton_value(
                errors, "DiagnosticRetrospectiveStore.FALLBACK_APP_VERSION_NAME", fb_matches, expected_ver
            )

    agents_path = repo_root / "AGENTS.md"
    if not agents_path.is_file():
        errors.append("Missing required version-parity file: AGENTS.md")
    else:
        agents_clean = _strip_html_comments_and_fences(agents_path.read_text(encoding="utf-8"))
        try:
            agents_id = _extract_markdown_section(agents_clean, "## Identity & Naming Bridge")
        except ValueError as exc:
            errors.append(f"AGENTS.md {exc}")
            agents_id = None
        else:
            if agents_id is None:
                errors.append("AGENTS.md missing `## Identity & Naming Bridge` section for version parity")
        if agents_id is not None:
            if valid_release:
                ag_vers = re.findall(r"`v(\d+\.\d+\.\d+[^`]*)`", agents_id)
                _assert_singleton_value(errors, "AGENTS.md release_version", ag_vers, expected_ver)
            if valid_vc:
                ag_vcs = re.findall(r"`versionCode=(\d+)`", agents_id)
                _assert_singleton_value(errors, "AGENTS.md versionCode", ag_vcs, expected_vc_str)

    arch_path = repo_root / "ARCHITECTURE.md"
    if not arch_path.is_file():
        errors.append("Missing required version-parity file: ARCHITECTURE.md")
    else:
        arch_clean = _strip_html_comments_and_fences(arch_path.read_text(encoding="utf-8"))
        if valid_release:
            arch_intro = _extract_markdown_intro(arch_clean)
            ar_vers = re.findall(r"\brelease\s+`([^`]+)`", arch_intro)
            _assert_singleton_value(errors, "ARCHITECTURE.md release_version", ar_vers, expected_ver)
        if valid_vc:
            try:
                arch_id = _extract_markdown_section(arch_clean, "## 1. Identity & Backward-Compatibility Naming Bridge")
            except ValueError as exc:
                errors.append(f"ARCHITECTURE.md {exc}")
                arch_id = None
            else:
                if arch_id is None:
                    errors.append("ARCHITECTURE.md missing `## 1. Identity & Backward-Compatibility Naming Bridge` section")
            if arch_id is not None:
                ar_vcs = re.findall(r"`versionCode=(\d+)`", arch_id)
                _assert_singleton_value(errors, "ARCHITECTURE.md versionCode", ar_vcs, expected_vc_str)

    pom_path = repo_root / "pom.xml"
    if not pom_path.is_file():
        errors.append("Missing required version-parity file: pom.xml")
    else:
        try:
            pom_root = ET.fromstring(pom_path.read_text(encoding="utf-8"))
            releases = [
                (child.text or "").strip()
                for props in pom_root
                if _xml_local_name(props.tag) == "properties"
                for child in props
                if _xml_local_name(child.tag) == "maven.compiler.release"
            ]
            _assert_singleton_value(
                errors,
                "root pom.xml <maven.compiler.release>",
                releases,
                str(facts.get("java_release")),
            )
        except ET.ParseError as exc:
            errors.append(f"pom.xml invalid XML: {exc}")

    lock_engine = repo_root / "protocol-core/src/main/java/io/shafthq/chaosterm/core/LockHashEngine.java"
    if lock_engine.is_file():
        le_text = lock_engine.read_text(encoding="utf-8")
        iters = _parse_java_int_constant(le_text, ("PBKDF2_ITERATIONS",))
        if iters != facts.get("pbkdf2_default_iterations"):
            errors.append(
                f"LockHashEngine.PBKDF2_ITERATIONS ({iters}) != canonical-facts pbkdf2_default_iterations ({facts.get('pbkdf2_default_iterations')})"
            )

    for py_rel in ("scripts/chaos_phone_fingerprint.py", "scripts/provision_and_lock.py"):
        py_path = repo_root / py_rel
        if py_path.is_file():
            py_txt = py_path.read_text(encoding="utf-8")
            m_min = re.search(r"(?m)^PBKDF2_MIN_ITERATIONS\s*=\s*([0-9_]+)\b", py_txt)
            m_max = re.search(r"(?m)^PBKDF2_MAX_ITERATIONS\s*=\s*([0-9_]+)\b", py_txt)
            if m_min and int(m_min.group(1).replace("_", "")) != facts.get("pbkdf2_min_iterations"):
                errors.append(f"{py_rel} PBKDF2_MIN_ITERATIONS mismatches canonical-facts.json")
            if m_max and int(m_max.group(1).replace("_", "")) != facts.get("pbkdf2_max_iterations"):
                errors.append(f"{py_rel} PBKDF2_MAX_ITERATIONS mismatches canonical-facts.json")

    pty_mgr = repo_root / "chaos-server/src/main/java/io/shafthq/chaosterm/server/PtySessionManager.java"
    if pty_mgr.is_file():
        pty_txt = pty_mgr.read_text(encoding="utf-8")
        sb = _parse_java_int_constant(pty_txt, ("SCROLLBACK_BUFFER_BYTES",))
        tail = _parse_java_int_constant(pty_txt, ("INITIAL_TAIL_REPLAY_BYTES",))
        if sb != facts.get("scrollback_buffer_bytes"):
            errors.append(f"PtySessionManager.SCROLLBACK_BUFFER_BYTES ({sb}) != {facts.get('scrollback_buffer_bytes')}")
        if tail != facts.get("initial_tail_replay_bytes"):
            errors.append(
                f"PtySessionManager.INITIAL_TAIL_REPLAY_BYTES ({tail}) != {facts.get('initial_tail_replay_bytes')}"
            )

    oidc_ver = repo_root / "chaos-server/src/main/java/io/shafthq/chaosterm/server/OidcTokenVerifier.java"
    if oidc_ver.is_file():
        oidc_txt = oidc_ver.read_text(encoding="utf-8")
        skew = _parse_java_int_constant(oidc_txt, ("CLOCK_SKEW_SECONDS",))
        cooldown = _parse_java_int_constant(oidc_txt, ("UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS",))
        if skew != facts.get("oidc_clock_skew_seconds"):
            errors.append(f"OidcTokenVerifier.CLOCK_SKEW_SECONDS ({skew}) != {facts.get('oidc_clock_skew_seconds')}")
        if cooldown != facts.get("jwks_unknown_kid_cooldown_seconds"):
            errors.append(
                f"OidcTokenVerifier.UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS ({cooldown}) != {facts.get('jwks_unknown_kid_cooldown_seconds')}"
            )

    pkce_mgr = repo_root / "android-app/src/main/java/io/shafthq/chaosterm/android/OidcPkceAuthManager.java"
    if pkce_mgr.is_file():
        pkce_txt = pkce_mgr.read_text(encoding="utf-8")
        m_scope = re.search(r'OAUTH_SCOPE\s*=\s*"([^"]+)"', pkce_txt)
        if m_scope and m_scope.group(1) != facts.get("oauth_scopes"):
            errors.append(
                f"OidcPkceAuthManager.OAUTH_SCOPE ({m_scope.group(1)!r}) does not match canonical-facts.json oauth_scopes"
            )

    ansi_buf = repo_root / "protocol-core/src/main/java/io/shafthq/chaosterm/core/AnsiTerminalBuffer.java"
    if ansi_buf.is_file():
        ansi_txt = ansi_buf.read_text(encoding="utf-8")
        min_c = _parse_java_int_constant(ansi_txt, ("MIN_TERMINAL_COLS", "MIN_COLS"))
        max_r = _parse_java_int_constant(ansi_txt, ("MAX_TERMINAL_ROWS", "MAX_DYNAMIC_SCREEN_ROWS"))
        if min_c is not None and min_c != facts.get("terminal_min_cols"):
            errors.append(f"AnsiTerminalBuffer min cols ({min_c}) != {facts.get('terminal_min_cols')}")
        if max_r is not None and max_r != facts.get("terminal_max_rows"):
            errors.append(f"AnsiTerminalBuffer max rows ({max_r}) != {facts.get('terminal_max_rows')}")
        if "MIN_TERMINAL_ROWS" in ansi_txt:
            min_r = _parse_java_int_constant(ansi_txt, ("MIN_TERMINAL_ROWS",))
            max_c = _parse_java_int_constant(ansi_txt, ("MAX_TERMINAL_COLS",))
            if min_r != facts.get("terminal_min_rows"):
                errors.append(f"AnsiTerminalBuffer.MIN_TERMINAL_ROWS ({min_r}) != {facts.get('terminal_min_rows')}")
            if max_c != facts.get("terminal_max_cols"):
                errors.append(f"AnsiTerminalBuffer.MAX_TERMINAL_COLS ({max_c}) != {facts.get('terminal_max_cols')}")

    daemon_main = repo_root / "chaos-server/src/main/java/io/shafthq/chaosterm/server/ChaosDaemonMain.java"
    if not daemon_main.is_file():
        errors.append(
            "Missing required version-parity file: chaos-server/src/main/java/io/shafthq/chaosterm/server/ChaosDaemonMain.java"
        )
    else:
        dm_txt = _strip_java_comments_preserving_lines(daemon_main.read_text(encoding="utf-8"))
        dm_matches = re.findall(r'\bstatic\s+final\s+String\s+VERSION\s*=\s*"([^"]+)"\s*;', dm_txt)
        if valid_release:
            _assert_singleton_value(errors, "ChaosDaemonMain.VERSION", dm_matches, expected_ver)

    live_java_stems = {
        p.stem
        for mod in ("protocol-core", "chaos-server", "android-app")
        for p in (repo_root / mod / "src" / "main" / "java").rglob("*.java")
        if p.is_file()
    }
    comp_map = facts.get("security_component_map")
    if not isinstance(comp_map, dict) or not comp_map:
        errors.append("canonical-facts.json missing non-empty `security_component_map`")
    else:
        for gate_key, class_name in comp_map.items():
            if not isinstance(class_name, str) or class_name not in live_java_stems:
                errors.append(
                    f"canonical-facts.json security_component_map[{gate_key!r}] -> {class_name!r} not found in src/main/java"
                )

    return errors


def _check_codeql_suppressions_parity(repo_root: Path) -> list[str]:
    """
    Validate `docs/governance/codeql-suppressions.json` (when present) against live source files,
    referenced symbols, `SECURITY.md` Delegated Alert Dismissal documentation, and `security-audit.yml`.
    """
    errors: list[str] = []
    sup_path = repo_root / "docs" / "governance" / "codeql-suppressions.json"
    if not sup_path.is_file():
        return errors

    try:
        data = json.loads(sup_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"docs/governance/codeql-suppressions.json invalid JSON: {exc}"]

    if data.get("schema_version") != "1.0":
        errors.append(f"Unsupported codeql-suppressions.json schema_version: {data.get('schema_version')!r}")

    suppressions = data.get("suppressions")
    if not isinstance(suppressions, list) or not suppressions:
        return ["docs/governance/codeql-suppressions.json must define a non-empty `suppressions` list"]

    security_path = repo_root / "SECURITY.md"
    security_text = security_path.read_text(encoding="utf-8") if security_path.is_file() else ""
    audit_wf_path = repo_root / ".github" / "workflows" / "security-audit.yml"
    audit_wf_text = audit_wf_path.read_text(encoding="utf-8") if audit_wf_path.is_file() else ""

    if "Delegated Alert Dismissal" not in security_text:
        errors.append("SECURITY.md must document org-level `Delegated Alert Dismissal` behavior")
    if audit_wf_text and "codeql-suppressions.json" not in audit_wf_text:
        errors.append(".github/workflows/security-audit.yml must reference `docs/governance/codeql-suppressions.json`")

    for idx, entry in enumerate(suppressions):
        if not isinstance(entry, dict):
            errors.append(f"codeql-suppressions.json suppressions[{idx}] must be an object")
            continue
        alert_no = entry.get("alert_number")
        rule_id = str(entry.get("rule_id") or "").strip()
        rel_path = str(entry.get("path") or "").strip()
        symbol = str(entry.get("symbol") or "").strip()
        if not isinstance(alert_no, int) or alert_no <= 0 or not rule_id or not rel_path or not symbol:
            errors.append(f"codeql-suppressions.json suppressions[{idx}] missing alert_number/rule_id/path/symbol")
            continue

        src_file = repo_root / rel_path
        if not src_file.is_file() or not _path_exists_case_exact(repo_root, src_file):
            errors.append(f"codeql-suppressions.json alert #{alert_no} path does not exist: {rel_path}")
        else:
            src_text = src_file.read_text(encoding="utf-8")
            if symbol not in src_text:
                errors.append(
                    f"codeql-suppressions.json alert #{alert_no} symbol `{symbol}` not found in {rel_path}"
                )

        if f"#{alert_no}" not in security_text:
            errors.append(f"SECURITY.md missing documented CodeQL alert `#{alert_no}`")
        if rule_id not in security_text:
            errors.append(f"SECURITY.md missing documented CodeQL rule `{rule_id}`")
        if rel_path not in security_text:
            errors.append(f"SECURITY.md missing documented CodeQL path `{rel_path}`")

    return errors


def check_links(repo_root: Path, prelisted_files: list[str] | None = None) -> list[str]:
    errors: list[str] = []
    tracked = prelisted_files if prelisted_files is not None else list_repo_files(repo_root)

    md_scan_files = [
        rel
        for rel in tracked
        if rel.endswith((".md", ".mdc")) or rel == "llms.txt"
    ]
    anchor_cache: dict[Path, set[str]] = {}
    inbound_links_to_docs: set[str] = set()
    all_doc_texts: list[str] = []

    for rel in md_scan_files:
        src_path = repo_root / rel
        if not src_path.is_file():
            continue
        text = src_path.read_text(encoding="utf-8")
        all_doc_texts.append(text)
        links = _extract_markdown_links(text)

        for lineno, raw_target in links:
            if raw_target.startswith(("http://", "https://", "mailto:", "tel:")):
                continue
            if "#" in raw_target:
                path_part, anchor_part = raw_target.split("#", 1)
            else:
                path_part, anchor_part = raw_target, ""

            path_part = unquote(path_part.strip())
            anchor_part = unquote(anchor_part.strip()).lower()

            if not path_part:
                resolved = src_path
            elif path_part.startswith("/"):
                resolved = (repo_root / path_part.lstrip("/")).resolve()
            else:
                resolved = (src_path.parent / path_part).resolve()

            if not _path_exists_case_exact(repo_root, resolved):
                errors.append(f"{rel}:{lineno} broken or wrong-case link target: {raw_target!r}")
                continue

            rel_resolved = resolved.relative_to(repo_root).as_posix()
            if rel_resolved.startswith("docs/") and rel_resolved != rel:
                inbound_links_to_docs.add(rel_resolved)

            if anchor_part and resolved.is_file() and (
                resolved.suffix.lower() in (".md", ".mdc") or resolved.name == "llms.txt"
            ):
                if resolved not in anchor_cache:
                    anchor_cache[resolved] = compute_gfm_anchors(resolved.read_text(encoding="utf-8"))
                if anchor_part not in anchor_cache[resolved]:
                    errors.append(
                        f"{rel}:{lineno} broken heading anchor #{anchor_part} in {rel_resolved}"
                    )

    combined_doc_corpus = "\n".join(all_doc_texts)
    for rel in tracked:
        if not rel.startswith("docs/"):
            continue
        if rel in inbound_links_to_docs:
            continue
        if rel.endswith((".json", ".jsonl")) and (rel in combined_doc_corpus or Path(rel).name in combined_doc_corpus):
            continue
        errors.append(f"Orphan unlinked documentation/asset file under docs/: {rel}")

    java_inner_by_outer: dict[str, set[str]] = {}
    decl_re = re.compile(r"\b(?:class|interface|enum|record)\s+([A-Z][A-Za-z0-9_]*)\b")
    for mod in ("protocol-core", "chaos-server", "android-app"):
        java_root = repo_root / mod / "src" / "main" / "java"
        if not java_root.is_dir():
            continue
        for jf in java_root.rglob("*.java"):
            java_inner_by_outer[jf.stem] = set(decl_re.findall(jf.read_text(encoding="utf-8")))

    symbol_checked_docs = [
        rel
        for rel in tracked
        if rel in ("SECURITY.md", "ARCHITECTURE.md", "README.md", "GLOSSARY.md", "AGENTS.md")
        or (rel.startswith("docs/") and rel.endswith(".md"))
    ]
    java_file_tick_re = re.compile(r"`(?:[A-Za-z0-9_./-]+/)?([A-Z][A-Za-z0-9_]*)\.java`")
    fqcn_tick_re = re.compile(r"`io\.shafthq\.chaosterm\.[a-z]+\.([A-Z][A-Za-z0-9_.]*)`")
    nested_tick_re = re.compile(r"`([A-Z][A-Za-z0-9_]+)\.([A-Z][A-Za-z0-9_]+)`")

    for rel in symbol_checked_docs:
        doc_path = repo_root / rel
        if not doc_path.is_file():
            continue
        doc_text = doc_path.read_text(encoding="utf-8")
        for ghost in KNOWN_GHOST_SYMBOLS:
            if ghost in doc_text:
                for m_ghost in re.finditer(rf"\b{re.escape(ghost)}\b", doc_text):
                    ln = doc_text.count("\n", 0, m_ghost.start()) + 1
                    errors.append(f"{rel}:{ln} references stale ghost symbol/file {ghost!r}")

        if rel in ("SECURITY.md", "ARCHITECTURE.md", "README.md"):
            if ".java`" in doc_text:
                for m_jf in java_file_tick_re.finditer(doc_text):
                    cls_name = m_jf.group(1)
                    if cls_name not in java_inner_by_outer:
                        ln = doc_text.count("\n", 0, m_jf.start()) + 1
                        errors.append(f"{rel}:{ln} references non-existent Java source `{cls_name}.java`")
            if "io.shafthq.chaosterm." in doc_text:
                for m_fq in fqcn_tick_re.finditer(doc_text):
                    parts = m_fq.group(1).split(".")
                    outer = parts[0]
                    ln = doc_text.count("\n", 0, m_fq.start()) + 1
                    if outer not in java_inner_by_outer:
                        errors.append(f"{rel}:{ln} references non-existent class `{m_fq.group(0).strip('`')}`")
                    elif len(parts) > 1 and parts[1] not in java_inner_by_outer[outer]:
                        errors.append(f"{rel}:{ln} references non-existent nested symbol `{parts[0]}.{parts[1]}`")
            if "." in doc_text:
                for m_nested in nested_tick_re.finditer(doc_text):
                    outer, inner = m_nested.group(1), m_nested.group(2)
                    if outer in java_inner_by_outer and inner not in java_inner_by_outer[outer]:
                        ln = doc_text.count("\n", 0, m_nested.start()) + 1
                        errors.append(f"{rel}:{ln} references non-existent nested type `{outer}.{inner}`")

    errors.extend(_check_canonical_facts_parity(repo_root))
    errors.extend(_check_codeql_suppressions_parity(repo_root))
    return errors


# ---------------------------------------------------------------------------
# Sub-Gate 4: --check-ledger
# ---------------------------------------------------------------------------
def check_ledger(repo_root: Path) -> list[str]:
    errors: list[str] = []
    ledger_script = repo_root / "scripts" / "retro_ledger.py"
    ledger_jsonl = repo_root / "docs" / "retrospectives" / "ledger.jsonl"
    active_md = repo_root / "docs" / "retrospectives" / "ACTIVE_INVARIANTS.md"

    for req_path in (ledger_script, ledger_jsonl, active_md):
        if not req_path.is_file():
            errors.append(f"Missing retrospective ledger artifact: {req_path.relative_to(repo_root).as_posix()}")
    if errors:
        return errors

    subcmds = (["verify"], ["render", "--check"])
    procs = [
        (
            subcmd,
            subprocess.Popen(
                [sys.executable, "-B", str(ledger_script), *subcmd],
                cwd=str(repo_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ),
        )
        for subcmd in subcmds
    ]
    for subcmd, proc in procs:
        out, err = proc.communicate()
        if proc.returncode != 0:
            detail = (err or out).strip()
            errors.append(f"`retro_ledger.py {' '.join(subcmd)}` failed (exit {proc.returncode}): {detail}")

    return errors


# ---------------------------------------------------------------------------
# Sub-Gate 5: --check-hygiene & --check-archive
# ---------------------------------------------------------------------------
def _is_test_fixture_path(rel_posix: str) -> bool:
    name = Path(rel_posix).name
    return ("/src/test/" in rel_posix) or name.startswith("test_") or name.endswith("Test.java")


def _scan_text_against_denylist(
    text: str,
    active_denylist: frozenset[str],
    raw_word_cache: dict[str, str | None],
) -> tuple[int, str] | None:
    """
    Single-pass C-engine word scan with repository-wide raw-word memoization.
    Evaluates SHA-256 and CamelCase humps at most once per unique identifier across the repo.
    """
    for raw_tok in set(_WORD_TOKEN_RE.findall(text)):
        if raw_tok in raw_word_cache:
            hit = raw_word_cache[raw_tok]
        else:
            low = raw_tok.lower()
            d = _fast_hash_lower_token(low)
            hit = d if d in active_denylist else None
            if hit is None and not raw_tok.islower() and not raw_tok.isupper():
                for sub in _CAMEL_SUBTOKEN_RE.findall(raw_tok):
                    sub_d = _fast_hash_lower_token(sub.lower())
                    if sub_d in active_denylist:
                        hit = sub_d
                        break
            raw_word_cache[raw_tok] = hit
        if hit is not None:
            m = re.search(rf"\b{re.escape(raw_tok)}\b", text)
            pos = m.start() if m else text.find(raw_tok)
            return text.count("\n", 0, max(0, pos)) + 1, hit

    if "-" in text:
        for hy_tok in set(_HYPHEN_TOKEN_RE.findall(text)):
            if hy_tok in raw_word_cache:
                hit = raw_word_cache[hy_tok]
            else:
                d = _fast_hash_lower_token(hy_tok.lower())
                hit = d if d in active_denylist else None
                raw_word_cache[hy_tok] = hit
            if hit is not None:
                pos = text.find(hy_tok)
                return text.count("\n", 0, max(0, pos)) + 1, hit

    return None


def check_hygiene(
    repo_root: Path,
    extra_denylist_digests: frozenset[str] = frozenset(),
    prelisted_files: list[str] | None = None,
) -> list[str]:
    errors: list[str] = []
    active_denylist = SALTED_DENYLIST_SHA256 | extra_denylist_digests
    raw_word_cache: dict[str, str | None] = {}

    # 1. Enforce 40-char GitHub Action SHA pinning across all workflows and composite actions.
    yaml_files: list[Path] = []
    wf_dir = repo_root / ".github" / "workflows"
    if wf_dir.is_dir():
        yaml_files.extend(sorted(wf_dir.glob("*.y*ml")))
    actions_dir = repo_root / ".github" / "actions"
    if actions_dir.is_dir():
        yaml_files.extend(sorted(actions_dir.rglob("action.y*ml")))

    for yf in yaml_files:
        rel_yf = yf.relative_to(repo_root).as_posix()
        for lineno, line in enumerate(_split_lines_lf(yf.read_text(encoding="utf-8")), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "uses:" not in stripped:
                continue
            m_uses = _ACTION_USES_RE.match(stripped)
            if m_uses:
                target = m_uses.group(1).strip("'\"")
                if target.startswith("./"):
                    local_action_dir = (repo_root / target[2:]).resolve()
                    if not (
                        (local_action_dir / "action.yml").is_file()
                        or (local_action_dir / "action.yaml").is_file()
                    ):
                        errors.append(f"{rel_yf}:{lineno} local composite action missing: {target}")
                    continue
                if not _ACTION_SHA_PIN_RE.fullmatch(target):
                    errors.append(f"{rel_yf}:{lineno} unpinned GitHub Action reference (must be 40-char SHA): {target}")

    # 2. Enforce zero forbidden secret/keystore/pairing globs in repository files.
    forbidden_globs = _load_canonical_forbidden_globs(repo_root)
    tracked = prelisted_files if prelisted_files is not None else list_repo_files(repo_root)
    for rel in tracked:
        if _matches_forbidden_glob(rel, forbidden_globs):
            errors.append(f"Forbidden secret/keystore/pairing file tracked in repository: {rel}")

    # 3. Binary keystore magic bytes & fast whole-file text hygiene scan.
    for rel in tracked:
        fpath = repo_root / rel
        if not fpath.is_file():
            continue
        size = fpath.stat().st_size
        if size > 1_500_000:
            with fpath.open("rb") as fh:
                head = fh.read(4)
            if head in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
                errors.append(f"{rel} contains binary Java KeyStore (JKS/JCEKS) magic header")
            continue

        raw_bytes = fpath.read_bytes().replace(b"\r\n", b"\n")
        if len(raw_bytes) >= 4 and raw_bytes[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
            errors.append(f"{rel} contains binary Java KeyStore (JKS/JCEKS) magic header")
            continue

        try:
            content = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue

        if not _is_test_fixture_path(rel):
            if "PRIVATE KEY-----" in content:
                for m_pem in _PEM_PRIVATE_KEY_RE.finditer(content):
                    ln = content.count("\n", 0, m_pem.start()) + 1
                    errors.append(f"{rel}:{ln} -> PEM private key header detected")
            for m_fwd in _FORWARD_OAUTH_RE.finditer(content):
                ln = content.count("\n", 0, m_fwd.start()) + 1
                errors.append(f"{rel}:{ln} -> Forward OIDC OAuth Client ID leak detected")
            for m_rev in _REVERSE_OAUTH_RE.finditer(content):
                ln = content.count("\n", 0, m_rev.start()) + 1
                errors.append(f"{rel}:{ln} -> Reverse-DNS OIDC OAuth scheme leak detected")

        if rel != "LICENSE":
            deny_hit = _scan_text_against_denylist(content, active_denylist, raw_word_cache)
            if deny_hit is not None:
                ln, digest_hit = deny_hit
                errors.append(
                    f"{rel}:{ln} -> Forbidden hardware/personal identifier matched salted SHA-256 {digest_hit[:16]}..."
                )

            if "@" in content:
                for m_email in _EMAIL_CANDIDATE_RE.finditer(content):
                    domain = m_email.group(2).lower()
                    tld = domain.rsplit(".", 1)[-1]
                    if tld in NON_EMAIL_FILE_EXTS:
                        continue
                    if domain not in ALLOWED_PLACEHOLDER_EMAIL_DOMAINS:
                        ln = content.count("\n", 0, m_email.start()) + 1
                        errors.append(f"{rel}:{ln} -> Non-placeholder email domain detected (@{domain})")

            if "/home/" in content:
                for m_home in _HOME_PATH_RE.finditer(content):
                    uname = m_home.group(1).lower()
                    if uname not in ALLOWED_GENERIC_HOME_USERS:
                        ln = content.count("\n", 0, m_home.start()) + 1
                        errors.append(f"{rel}:{ln} -> Personal /home/<username> path detected")

            if "/media/" in content:
                for m_media in _MEDIA_PATH_RE.finditer(content):
                    uname = m_media.group(1).lower()
                    if uname not in ALLOWED_GENERIC_HOME_USERS:
                        ln = content.count("\n", 0, m_media.start()) + 1
                        errors.append(f"{rel}:{ln} -> Personal /media/<username> path detected")

            if rel.endswith(".java") and rel.startswith(("protocol-core/src/main/", "android-app/src/main/")):
                code_only = _strip_java_comments_preserving_lines(content)
                for m_api29 in ANDROID_API29_FORBIDDEN_STDLIB_RE.finditer(code_only):
                    ln = code_only.count("\n", 0, m_api29.start()) + 1
                    errors.append(
                        f"{rel}:{ln} -> Android API 30+ stdlib call '{m_api29.group(0).strip()}' "
                        f"forbidden under minSdk 29 zero-desugar"
                    )
                for ln, tok in _scan_java_icu_u_violations(content):
                    errors.append(
                        f"{rel}:{ln} -> Android API 29 ICU regex '{tok}' rejected under minSdk 29 "
                        f"(PatternSyntaxException)"
                    )

            if rel.endswith(".java") and "/src/test/" in rel and "Test" in Path(rel).name:
                test_code_only = _strip_java_comments_and_strings_preserving_lines(content)
                for m_sleep in _JAVA_THREAD_SLEEP_RE.finditer(test_code_only):
                    ln = test_code_only.count("\n", 0, m_sleep.start()) + 1
                    errors.append(f"{rel}:{ln} -> Forbidden Thread.sleep( in Java test file")

            if rel.startswith("scripts/test_") and rel.endswith(".py") and "/" not in rel[len("scripts/"):]:
                for ln, msg in _scan_python_time_sleep_violations(content):
                    errors.append(f"{rel}:{ln} -> {msg}")

    return errors


def check_archive(
    archive_path: Path,
    extra_denylist_digests: frozenset[str] = frozenset(),
) -> list[str]:
    """Verify an unsealed `.apk`, `.jar`, or `.zip` artifact contains zero secrets, lock files, or live OAuth IDs."""
    errors: list[str] = []
    if not archive_path.is_file():
        return [f"Archive does not exist: {archive_path}"]
    if not zipfile.is_zipfile(archive_path):
        return [f"Archive is not a valid ZIP/JAR/APK file: {archive_path}"]

    active_denylist = SALTED_DENYLIST_SHA256 | extra_denylist_digests
    raw_word_cache: dict[str, str | None] = {}
    forbidden_suffixes = (".p12", ".pfx", ".jks", ".keystore")
    forbidden_names = {
        "chaosterm-lock.properties",
        "pairing.yaml",
        "devices.json",
        "runtime-status.json",
        "host-dock-seal.hmac",
    }

    with zipfile.ZipFile(archive_path, "r") as zf:
        for entry_name in zf.namelist():
            norm = entry_name.lstrip("/")
            base = Path(norm).name
            lower_norm = norm.lower()
            lower_base = base.lower()

            if (
                lower_norm.startswith(".chaosterm-secrets/")
                or "/.chaosterm-secrets/" in lower_norm
                or lower_base.endswith(forbidden_suffixes)
                or lower_base in forbidden_names
                or (lower_base.startswith("lock-bundle") and lower_base.endswith(".json"))
                or lower_base.startswith("server-retrospective.ndjson")
            ):
                errors.append(f"{archive_path.name} -> forbidden secret/lock entry packaged: {entry_name}")
                continue

            info = zf.getinfo(entry_name)
            if info.is_dir() or info.file_size > 2_000_000:
                continue

            if norm == "AndroidManifest.xml" and archive_path.suffix.lower() == ".apk":
                raw_axml = zf.read(entry_name)
                utf16_ascii = raw_axml.replace(b"\x00", b"").decode("latin-1", errors="ignore")
                if _REVERSE_OAUTH_RE.search(utf16_ascii) or _FORWARD_OAUTH_RE.search(utf16_ascii):
                    errors.append(
                        f"{archive_path.name}:AndroidManifest.xml -> Live OIDC OAuth scheme/client ID leaked inside unsealed APK"
                    )
                continue

            if lower_base.endswith((".properties", ".json", ".yml", ".yaml", ".toml", ".md", ".sh", ".py", ".mf", ".xml")):
                raw_bytes = zf.read(entry_name)
                try:
                    txt = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if "PRIVATE KEY-----" in txt and _PEM_PRIVATE_KEY_RE.search(txt):
                    errors.append(f"{archive_path.name}:{entry_name} -> PEM private key header inside archive")
                if _FORWARD_OAUTH_RE.search(txt) or _REVERSE_OAUTH_RE.search(txt):
                    errors.append(f"{archive_path.name}:{entry_name} -> OIDC OAuth Client ID leaked inside archive")
                if base != "LICENSE":
                    if _scan_text_against_denylist(txt, active_denylist, raw_word_cache) is not None:
                        errors.append(
                            f"{archive_path.name}:{entry_name} -> Forbidden hardware/personal identifier inside archive"
                        )

    return errors


_CALIBER_FORBIDDEN_HEXES: frozenset[str] = frozenset({"#005596", "#06080D", "#10141C", "#FF3B4D"})
_CALIBER_HEX_RE = re.compile(
    r"(?<![0-9A-Za-z])#([0-9A-Fa-f]{8}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{4}|[0-9A-Fa-f]{3})(?![0-9A-Za-z])"
)
_CALIBER_PATH_CMD_RE = re.compile(r"[A-Za-z]")
_CALIBER_PATH_TOKEN_RE = re.compile(r"[MLHVZ]|[-+]?(?:\d+(?:\.\d+)?|\.\d+)")
_CALIBER_PATH_SEP_RE = re.compile(r"[\s,]*")
_CALIBER_ALLOWED_CMDS: frozenset[str] = frozenset("MLHVZ")
_CALIBER_FORBIDDEN_SVG_TAGS: frozenset[str] = frozenset(
    {
        "script",
        "foreignobject",
        "image",
        "iframe",
        "embed",
        "object",
        "feimage",
        "animate",
        "animatetransform",
        "animatemotion",
        "set",
        "handler",
    }
)
_CALIBER_URI_ATTRS: frozenset[str] = frozenset({"href", "src", "action", "formaction", "data", "poster"})
_CALIBER_XML_DOCTYPE_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_CALIBER_CTRL_WS_RE = re.compile(r"[\x00-\x20\x7f]+")
_CALIBER_FORBIDDEN_SCHEMES: tuple[str, ...] = ("javascript:", "data:", "vbscript:", "http://", "https://")
_CALIBER_CSS_URL_RE = re.compile(r"\burl\s*\(\s*([^)]*)\)", re.IGNORECASE)
_CALIBER_CSS_IMPORT_RE = re.compile(r"@import\b", re.IGNORECASE)
_CALIBER_CSS_UNGUARDED_ANIM_RE = re.compile(
    r"(?:@keyframes\b|\banimation(?:-name|-duration|-timing-function|-delay|-iteration-count|-direction|-fill-mode|-play-state)?\s*:)",
    re.IGNORECASE,
)
_CALIBER_MEDIA_NO_PREF_RE = re.compile(
    r"@media\s*\(\s*prefers-reduced-motion\s*:\s*no-preference\s*\)\s*\{",
    re.IGNORECASE,
)
_CALIBER_GROUP_FORBIDDEN_ATTRS: frozenset[str] = frozenset({"pivotX", "pivotY", "rotation"})


def _extract_caliber_hexes(text: str) -> set[str]:
    out: set[str] = set()
    for m in _CALIBER_HEX_RE.finditer(text):
        h = m.group(1).upper()
        if len(h) == 3:
            out.add("#" + "".join(ch * 2 for ch in h))
        elif len(h) == 4:
            # Check both CSS #RGBA and Android #ARGB interpretations.
            out.add(f"#{h[0]*2}{h[1]*2}{h[2]*2}")
            out.add(f"#{h[1]*2}{h[2]*2}{h[3]*2}")
        elif len(h) == 6:
            out.add(f"#{h}")
        elif len(h) == 8:
            # Check BOTH CSS #RRGGBBAA (h[:6]) and Android #AARRGGBB (h[2:]) so neither bypasses.
            out.add(f"#{h[:6]}")
            out.add(f"#{h[2:]}")
    return out


_CALIBER_PATH_ALLOWED_CHARS_RE = re.compile(r"^[\s,MLHVZ0-9.+-]+$")


def _eval_mlhvz_vertices(path_data: str) -> list[tuple[float, float]] | None:
    """Evaluate strict absolute M/L/H/V/Z path commands into vertex coordinates; fail closed on any other command."""
    if not path_data or not _CALIBER_PATH_ALLOWED_CHARS_RE.fullmatch(path_data):
        return None
    all_cmds = _CALIBER_PATH_CMD_RE.findall(path_data)
    if not all_cmds or any(c not in _CALIBER_ALLOWED_CMDS for c in all_cmds):
        return None
    tokens: list[str] = []
    pos = 0
    end_pos = len(path_data)
    while pos < end_pos:
        m_sep = _CALIBER_PATH_SEP_RE.match(path_data, pos)
        if m_sep is not None:
            pos = m_sep.end()
        if pos >= end_pos:
            break
        m_tok = _CALIBER_PATH_TOKEN_RE.match(path_data, pos)
        if m_tok is None:
            return None
        tokens.append(m_tok.group(0))
        pos = m_tok.end()
    if not tokens:
        return None
    pts: list[tuple[float, float]] = []
    cmd: str | None = None
    cx, cy = 0.0, 0.0
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok.isalpha():
            if tok not in _CALIBER_ALLOWED_CMDS:
                return None
            cmd = tok
            i += 1
            if cmd == "Z":
                cmd = None
            continue
        if cmd in ("M", "L"):
            if i + 1 >= n or tokens[i + 1].isalpha():
                return None
            cx, cy = float(tok), float(tokens[i + 1])
            pts.append((cx, cy))
            i += 2
            if cmd == "M":
                cmd = "L"
        elif cmd == "H":
            cx = float(tok)
            pts.append((cx, cy))
            i += 1
        elif cmd == "V":
            cy = float(tok)
            pts.append((cx, cy))
            i += 1
        else:
            return None
    return pts if pts else None


def _resolve_confined_manifest_path(base_dir: Path, raw_rel: str, label: str) -> tuple[Path | None, str | None]:
    """Resolve a manifest-relative path strictly inside base_dir, rejecting absolute paths, .., and symlinks."""
    if not isinstance(raw_rel, str) or not raw_rel.strip():
        return None, f"{label}: empty path"
    cleaned = raw_rel.strip()
    if cleaned.startswith("/") or "\\" in cleaned or (len(cleaned) >= 2 and cleaned[1] == ":"):
        return None, f"{label}: absolute or drive-prefixed path forbidden ({raw_rel!r})"
    parts = cleaned.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        return None, f"{label}: path traversal or empty segment forbidden ({raw_rel!r})"
    base_resolved = base_dir.resolve()
    cur = base_dir
    for seg in parts:
        cur = cur / seg
        if cur.is_symlink():
            return None, f"{label}: symlink path forbidden ({raw_rel!r})"
    if not cur.is_file():
        return None, f"{label}: missing file ({raw_rel!r})"
    try:
        resolved = cur.resolve()
    except OSError as exc:
        return None, f"{label}: unable to resolve path ({exc})"
    if not resolved.is_relative_to(base_resolved):
        return None, f"{label}: path escapes base directory ({raw_rel!r})"
    return cur, None


def _has_forbidden_uri(raw_value: str, *, reject_protocol_relative: bool) -> str | None:
    compact = _CALIBER_CTRL_WS_RE.sub("", raw_value).casefold()
    for scheme in _CALIBER_FORBIDDEN_SCHEMES:
        if scheme in compact:
            return scheme
    if reject_protocol_relative and compact.startswith("//"):
        return "//"
    return None


def _strip_css_comments_and_strings(css: str) -> tuple[str | None, str | None]:
    """Linear-time quote-aware CSS comment & string-interior stripper; fails closed on unclosed constructs."""
    out: list[str] = []
    i = 0
    n = len(css)
    while i < n:
        ch = css[i]
        if ch == "/" and i + 1 < n and css[i + 1] == "*":
            end = css.find("*/", i + 2)
            if end == -1:
                return None, "unclosed CSS comment /*"
            out.append(" ")
            i = end + 2
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(quote)
            i += 1
            closed = False
            while i < n:
                c = css[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == quote:
                    out.append(quote)
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return None, f"unclosed CSS string {quote}"
            continue
        out.append(ch)
        i += 1
    return "".join(out), None


def _strip_css_comments_only(css: str) -> tuple[str | None, str | None]:
    """Quote-aware CSS /* ... */ comment stripper preserving string literals for URI inspection."""
    out: list[str] = []
    i = 0
    n = len(css)
    while i < n:
        ch = css[i]
        if ch == "/" and i + 1 < n and css[i + 1] == "*":
            end = css.find("*/", i + 2)
            if end == -1:
                return None, "unclosed CSS comment /*"
            out.append(" ")
            i = end + 2
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(quote)
            i += 1
            closed = False
            while i < n:
                c = css[i]
                if c == "\\" and i + 1 < n:
                    out.append(css[i:i + 2])
                    i += 2
                    continue
                out.append(c)
                i += 1
                if c == quote:
                    closed = True
                    break
            if not closed:
                return None, f"unclosed CSS string {quote}"
            continue
        out.append(ch)
        i += 1
    return "".join(out), None


def _audit_caliber_css(css_text: str, rel: str, *, allow_reduced_motion_media: bool) -> list[str]:
    errors: list[str] = []
    no_comments, c_err = _strip_css_comments_only(css_text)
    if c_err is not None or no_comments is None:
        errors.append(f"{rel}: malformed CSS ({c_err})")
        return errors

    # Check comment-stripped CSS url(...) targets and @import before stripping string interiors.
    if _CALIBER_CSS_IMPORT_RE.search(no_comments):
        errors.append(f"{rel}: forbidden CSS @import")
    for m_url in _CALIBER_CSS_URL_RE.finditer(no_comments):
        inner = m_url.group(1).strip().strip("'\"")
        bad = _has_forbidden_uri(inner, reject_protocol_relative=True)
        if bad is not None:
            errors.append(f"{rel}: forbidden CSS url(...) scheme {bad!r}")

    sanitized, err = _strip_css_comments_and_strings(no_comments)
    if err is not None or sanitized is None:
        errors.append(f"{rel}: malformed CSS ({err})")
        return errors

    # Verify global balanced braces so stray '}' cannot prematurely close a @media guard.
    depth = 0
    for ch in sanitized:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                errors.append(f"{rel}: malformed CSS (unexpected closing '}}')")
                return errors
    if depth != 0:
        errors.append(f"{rel}: malformed CSS (unclosed '{{')")
        return errors

    unguarded_parts: list[str] = []
    if allow_reduced_motion_media:
        pos = 0
        n = len(sanitized)
        while pos < n:
            m_med = _CALIBER_MEDIA_NO_PREF_RE.search(sanitized, pos)
            if m_med is None:
                unguarded_parts.append(sanitized[pos:])
                break
            unguarded_parts.append(sanitized[pos:m_med.start()])
            i = m_med.end()
            brace_depth = 1
            while i < n and brace_depth > 0:
                if sanitized[i] == "{":
                    brace_depth += 1
                elif sanitized[i] == "}":
                    brace_depth -= 1
                i += 1
            if brace_depth != 0:
                errors.append(f"{rel}: unclosed @media (prefers-reduced-motion: no-preference) block")
                return errors
            pos = i
    else:
        unguarded_parts.append(sanitized)

    unguarded = "".join(unguarded_parts)
    if _CALIBER_CSS_UNGUARDED_ANIM_RE.search(unguarded):
        errors.append(f"{rel}: unguarded CSS animation/@keyframes outside @media (prefers-reduced-motion: no-preference)")
    return errors


def _validate_opaque_512_rgb_png(raw: bytes, rel_label: str) -> list[str]:
    """Walk PNG chunks verifying 512x512, 8-bit RGB (color_type=2), zero tRNS transparency, and valid IEND."""
    errors: list[str] = []
    if len(raw) < 33 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return [f"{rel_label}: invalid PNG signature"]
    pos = 8
    total = len(raw)
    saw_ihdr = False
    saw_iend = False
    while pos < total:
        if pos + 12 > total:
            errors.append(f"{rel_label}: truncated PNG chunk header at offset {pos}")
            break
        chunk_len = struct.unpack(">I", raw[pos:pos + 4])[0]
        chunk_type = raw[pos + 4:pos + 8]
        data_start = pos + 8
        data_end = data_start + chunk_len
        if data_end + 4 > total:
            errors.append(f"{rel_label}: truncated PNG chunk {chunk_type!r}")
            break
        chunk_data = raw[data_start:data_end]
        if not saw_ihdr:
            if chunk_type != b"IHDR" or chunk_len != 13:
                errors.append(f"{rel_label}: first PNG chunk must be 13-byte IHDR")
                break
            w, h, bit_depth, color_type = struct.unpack(">IIBB", chunk_data[:10])
            if w != 512 or h != 512 or bit_depth != 8 or color_type != 2:
                errors.append(
                    f"{rel_label}: expected 512x512 8-bit opaque RGB PNG (bit_depth=8, color_type=2), "
                    f"got {w}x{h} bit_depth={bit_depth} color_type={color_type}"
                )
            saw_ihdr = True
        elif chunk_type == b"tRNS":
            errors.append(f"{rel_label}: forbidden PNG tRNS transparency chunk in opaque Play Store icon")
        elif chunk_type == b"IEND":
            saw_iend = True
            pos = data_end + 4
            break
        pos = data_end + 4
    if not saw_ihdr:
        errors.append(f"{rel_label}: missing PNG IHDR chunk")
    if not saw_iend:
        errors.append(f"{rel_label}: missing PNG IEND chunk")
    return errors


def _audit_caliber_svg(svg_path: Path, repo_root: Path, *, require_mlhvz: bool) -> list[str]:
    rel = svg_path.relative_to(repo_root).as_posix()
    if svg_path.is_symlink():
        return [f"{rel}: symlink SVG forbidden"]
    errors: list[str] = []
    try:
        text = svg_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"{rel}: unable to read SVG ({exc})"]
    if _CALIBER_XML_DOCTYPE_RE.search(text):
        return [f"{rel}: forbidden XML <!DOCTYPE/<!ENTITY declaration"]
    try:
        root_el = ET.fromstring(text)
    except ET.ParseError as exc:
        return [f"{rel}: invalid XML ({exc})"]
    if _xml_local_name(root_el.tag) != "svg":
        errors.append(f"{rel}: root element must be <svg>")
    if root_el.attrib.get("data-geometry") != "caliber-v1":
        errors.append(f'{rel}: missing data-geometry="caliber-v1"')
    if not (root_el.attrib.get("viewBox") or "").strip():
        errors.append(f"{rel}: missing viewBox")

    color_chunks: list[str] = []
    for elem in root_el.iter():
        tag = _xml_local_name(elem.tag)
        tag_cf = tag.casefold()
        if tag_cf in _CALIBER_FORBIDDEN_SVG_TAGS:
            errors.append(f"{rel}: forbidden SVG tag <{tag}>")
        if require_mlhvz and tag == "path":
            bad_cmds = {
                c for c in _CALIBER_PATH_CMD_RE.findall(elem.attrib.get("d", "")) if c not in _CALIBER_ALLOWED_CMDS
            }
            if bad_cmds:
                errors.append(f"{rel}: non-MLHVZ path commands {sorted(bad_cmds)}")
        for k, v in elem.attrib.items():
            lk = _xml_local_name(k).casefold()
            if lk.startswith("on"):
                errors.append(f"{rel}: forbidden SVG event handler {lk}")
            bad_uri = _has_forbidden_uri(v, reject_protocol_relative=(lk in _CALIBER_URI_ATTRS))
            if bad_uri is not None:
                errors.append(f"{rel}: forbidden URI scheme {bad_uri!r} in attribute {lk}")
            if lk == "style":
                errors.extend(_audit_caliber_css(v, rel, allow_reduced_motion_media=False))
            color_chunks.append(v)
        if tag_cf == "style":
            css_body = "".join(elem.itertext())
            errors.extend(_audit_caliber_css(css_body, rel, allow_reduced_motion_media=True))
        for txt in (elem.text, elem.tail):
            if txt:
                bad_uri = _has_forbidden_uri(txt, reject_protocol_relative=False)
                if bad_uri is not None:
                    errors.append(f"{rel}: forbidden URI scheme {bad_uri!r} in <{tag}>")
                color_chunks.append(txt)

    found_hexes = _extract_caliber_hexes("\n".join(color_chunks))
    for bad_hex in sorted(_CALIBER_FORBIDDEN_HEXES & found_hexes):
        errors.append(f"{rel}: forbidden Caliber Color-Partition/legacy hex {bad_hex}")
    return errors


def _parse_android_xml_strict(xml_path: Path, rel_label: str) -> tuple[ET.Element | None, list[str]]:
    if xml_path.is_symlink():
        return None, [f"{rel_label}: symlink XML forbidden"]
    if not xml_path.is_file():
        return None, [f"{rel_label}: missing"]
    try:
        raw_txt = xml_path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, [f"{rel_label}: unable to read ({exc})"]
    if _CALIBER_XML_DOCTYPE_RE.search(raw_txt):
        return None, [f"{rel_label}: forbidden XML <!DOCTYPE/<!ENTITY declaration"]
    try:
        return ET.fromstring(raw_txt), []
    except ET.ParseError as exc:
        return None, [f"{rel_label}: invalid XML ({exc})"]


def _extract_xml_element_hexes(root_el: ET.Element) -> set[str]:
    """Extract hex colors strictly from parsed XML element attributes (immune to XML comment spoofing)."""
    chunks: list[str] = []
    for elem in root_el.iter():
        chunks.extend(elem.attrib.values())
    return _extract_caliber_hexes("\n".join(chunks))


def _audit_caliber_vector_icon(
    xml_path: Path,
    rel_label: str,
    ans: str,
    *,
    expected_vp: str,
    required_fill_hexes: tuple[str, ...],
    allowed_fill_hexes: frozenset[str] | None = None,
    max_radius_dp: float | None = None,
    bounds_box_dp: tuple[float, float] | None = None,
) -> list[str]:
    """Audit a 3-path Caliber Android VectorDrawable strictly via XML AST (zero sibling-path/comment bypass)."""
    root_el, errs = _parse_android_xml_strict(xml_path, rel_label)
    if root_el is None:
        return errs
    if _xml_local_name(root_el.tag) != "vector":
        errs.append(f"{rel_label}: root element must be <vector>")
        return errs
    if (
        root_el.attrib.get(f"{ans}viewportWidth") != expected_vp
        or root_el.attrib.get(f"{ans}viewportHeight") != expected_vp
    ):
        errs.append(f"{rel_label}: viewport must be {expected_vp}x{expected_vp}")
    if (
        root_el.attrib.get(f"{ans}width") != f"{expected_vp}dp"
        or root_el.attrib.get(f"{ans}height") != f"{expected_vp}dp"
    ):
        errs.append(f"{rel_label}: dimensions must be {expected_vp}dp x {expected_vp}dp")

    el_hexes = _extract_xml_element_hexes(root_el)
    for bad_hex in sorted(_CALIBER_FORBIDDEN_HEXES & el_hexes):
        errs.append(f"{rel_label}: forbidden hex {bad_hex}")
    for req_hex in required_fill_hexes:
        if req_hex not in el_hexes:
            errs.append(f"{rel_label}: missing required Caliber hex {req_hex}")

    for child in root_el.iter():
        lname = _xml_local_name(child.tag)
        if lname not in ("vector", "group", "path"):
            errs.append(f"{rel_label}: unexpected VectorDrawable element <{lname}>")

    all_groups = [el for el in root_el.iter() if _xml_local_name(el.tag) == "group"]
    all_paths = [el for el in root_el.iter() if _xml_local_name(el.tag) == "path"]
    if len(all_groups) != 1:
        errs.append(f"{rel_label}: expected exactly 1 <group>, found {len(all_groups)}")
        return errs
    grp = all_groups[0]
    direct_grp_paths = [ch for ch in grp if _xml_local_name(ch.tag) == "path"]
    if len(all_paths) != len(direct_grp_paths):
        errs.append(f"{rel_label}: sibling/untransformed <path> outside transform <group> forbidden")
    if len(direct_grp_paths) != 3:
        errs.append(f"{rel_label}: expected 3 pure-symbol paths, found {len(direct_grp_paths)}")

    for attr_k in grp.attrib:
        if _xml_local_name(attr_k) in _CALIBER_GROUP_FORBIDDEN_ATTRS:
            errs.append(f"{rel_label}: forbidden <group> transform attribute {_xml_local_name(attr_k)}")

    try:
        tx = float(grp.attrib.get(f"{ans}translateX", "0"))
        ty = float(grp.attrib.get(f"{ans}translateY", "0"))
        sx = float(grp.attrib.get(f"{ans}scaleX", "1"))
        sy = float(grp.attrib.get(f"{ans}scaleY", "1"))
    except ValueError as exc:
        errs.append(f"{rel_label}: invalid group transform ({exc})")
        return errs

    center = float(expected_vp) / 2.0
    max_r = 0.0
    for p_el in direct_grp_paths:
        fill_raw = p_el.attrib.get(f"{ans}fillColor", "")
        fill_hexes = _extract_caliber_hexes(fill_raw)
        if not fill_hexes:
            errs.append(f"{rel_label}: path missing valid android:fillColor")
        elif allowed_fill_hexes is not None and not fill_hexes.issubset(allowed_fill_hexes):
            errs.append(f"{rel_label}: disallowed path fillColor {fill_raw!r}")
        pts = _eval_mlhvz_vertices(p_el.attrib.get(f"{ans}pathData", ""))
        if not pts:
            errs.append(f"{rel_label}: invalid or non-MLHVZ pathData")
            continue
        for x, y in pts:
            mx = tx + x * sx
            my = ty + y * sy
            if max_radius_dp is not None:
                r = math.hypot(mx - center, my - center)
                if r > max_r:
                    max_r = r
            if bounds_box_dp is not None:
                lo, hi = bounds_box_dp
                if mx < lo or mx > hi or my < lo or my > hi:
                    errs.append(
                        f"{rel_label}: mapped vertex ({mx:.2f}, {my:.2f})dp outside [{lo:.0f}, {hi:.0f}]dp optical box"
                    )

    if max_radius_dp is not None and max_r >= max_radius_dp:
        errs.append(f"{rel_label}: safe-zone overflow r_max={max_r:.2f}dp >= {max_radius_dp:.0f}dp")
    return errs


def check_brand(repo_root: Path, *, require_present: bool = False) -> list[str]:
    """Verify Caliber Design System v2.0 (caliber-v1) adaptive icons, brand SVGs, manifest & applicationId."""
    errors: list[str] = []
    brand_dir = repo_root / "docs" / "brand"
    manifest_json_path = brand_dir / "brand-manifest.json"
    res_dir = repo_root / "android-app" / "src" / "main" / "res"

    if not require_present and not manifest_json_path.is_file() and not (res_dir / "drawable" / "ic_launcher_background.xml").is_file():
        return errors

    ans = "{http://schemas.android.com/apk/res/android}"

    # 1. Frozen Android applicationId & unified Space-Separated Title Case launcher label (#314)
    am_root, am_errs = _parse_android_xml_strict(
        repo_root / "android-app" / "src" / "main" / "AndroidManifest.xml",
        "android-app/src/main/AndroidManifest.xml",
    )
    errors.extend(am_errs)
    if am_root is not None:
        if am_root.attrib.get("package") != "io.shafthq.chaosterm.android":
            errors.append(
                f"android-app/src/main/AndroidManifest.xml: package={am_root.attrib.get('package')!r} != 'io.shafthq.chaosterm.android'"
            )
        app_nodes = am_root.findall("application")
        if len(app_nodes) != 1 or app_nodes[0].attrib.get(f"{ans}label") != "@string/app_name":
            errors.append(
                "android-app/src/main/AndroidManifest.xml: <application> android:label must reference '@string/app_name'"
            )

    strings_path = res_dir / "values" / "strings.xml"
    if not strings_path.is_file():
        if am_root is not None:
            errors.append("android-app/src/main/res/values/strings.xml: missing required strings.xml")
    else:
        str_root, str_errs = _parse_android_xml_strict(
            strings_path, "android-app/src/main/res/values/strings.xml"
        )
        errors.extend(str_errs)
        if str_root is not None:
            app_names = [
                (el.text or "").strip()
                for el in str_root.findall("string")
                if el.attrib.get("name") == "app_name"
            ]
            if app_names != ["Chaos Terminal"]:
                errors.append(
                    f"android-app/src/main/res/values/strings.xml: app_name={app_names!r} != ['Chaos Terminal']"
                )

    # 2. Android adaptive launcher background (#FFFFFF via parsed XML elements only, 0 legacy/Sapphire)
    bg_rel = "android-app/src/main/res/drawable/ic_launcher_background.xml"
    bg_root, bg_errs = _parse_android_xml_strict(res_dir / "drawable" / "ic_launcher_background.xml", bg_rel)
    errors.extend(bg_errs)
    if bg_root is not None:
        if _xml_local_name(bg_root.tag) != "vector":
            errors.append(f"{bg_rel}: root element must be <vector>")
        if bg_root.attrib.get(f"{ans}viewportWidth") != "108" or bg_root.attrib.get(f"{ans}viewportHeight") != "108":
            errors.append(f"{bg_rel}: viewport must be 108x108")
        bg_paths = [el for el in bg_root.iter() if _xml_local_name(el.tag) == "path"]
        if not bg_paths:
            errors.append(f"{bg_rel}: missing background <path>")
        bg_hexes = _extract_xml_element_hexes(bg_root)
        if "#FFFFFF" not in bg_hexes:
            errors.append(f"{bg_rel}: missing #FFFFFF Calm Canvas background")
        for bad_hex in sorted(_CALIBER_FORBIDDEN_HEXES & bg_hexes):
            errors.append(f"{bg_rel}: forbidden hex {bad_hex}")

    # 3. Android adaptive launcher foreground (108x108dp, 3 paths, r_max < 33dp, Color-Partition Law)
    errors.extend(
        _audit_caliber_vector_icon(
            res_dir / "drawable" / "ic_launcher_foreground.xml",
            "android-app/src/main/res/drawable/ic_launcher_foreground.xml",
            ans,
            expected_vp="108",
            required_fill_hexes=("#526378", "#00335C", "#C4162A"),
            allowed_fill_hexes=frozenset({"#526378", "#00335C", "#C4162A"}),
            max_radius_dp=33.0,
        )
    )

    # 4. Monochrome (108x108dp, #000000, 3 paths, r_max < 33dp) & 24dp status-bar icon ([2,22]dp, #FFFFFF)
    errors.extend(
        _audit_caliber_vector_icon(
            res_dir / "drawable" / "ic_launcher_monochrome.xml",
            "android-app/src/main/res/drawable/ic_launcher_monochrome.xml",
            ans,
            expected_vp="108",
            required_fill_hexes=("#000000",),
            allowed_fill_hexes=frozenset({"#000000"}),
            max_radius_dp=33.0,
        )
    )
    errors.extend(
        _audit_caliber_vector_icon(
            res_dir / "drawable" / "ic_stat_chaosterm.xml",
            "android-app/src/main/res/drawable/ic_stat_chaosterm.xml",
            ans,
            expected_vp="24",
            required_fill_hexes=("#FFFFFF",),
            allowed_fill_hexes=frozenset({"#FFFFFF"}),
            bounds_box_dp=(2.0, 22.0),
        )
    )

    # 5. mipmap-anydpi-v26 <background>, <foreground>, and <monochrome>
    for mip_name in ("ic_launcher.xml", "ic_launcher_round.xml"):
        mip_rel = f"android-app/src/main/res/mipmap-anydpi-v26/{mip_name}"
        m_root, m_errs = _parse_android_xml_strict(res_dir / "mipmap-anydpi-v26" / mip_name, mip_rel)
        errors.extend(m_errs)
        if m_root is None:
            continue
        if _xml_local_name(m_root.tag) != "adaptive-icon":
            errors.append(f"{mip_rel}: root must be <adaptive-icon>")
        for layer_tag, expected_ref in (
            ("background", "@drawable/ic_launcher_background"),
            ("foreground", "@drawable/ic_launcher_foreground"),
            ("monochrome", "@drawable/ic_launcher_monochrome"),
        ):
            layer_el = m_root.find(layer_tag)
            if layer_el is None or layer_el.attrib.get(f"{ans}drawable") != expected_ref:
                errors.append(f'{mip_rel}: missing <{layer_tag} android:drawable="{expected_ref}" />')

    # 6. Brand & asset SVGs (recursive with symlink & base-dir confinement)
    for base_dir, require_mlhvz in ((brand_dir, True), (repo_root / "docs" / "assets", False)):
        if not base_dir.is_dir():
            continue
        if base_dir.is_symlink():
            errors.append(f"{base_dir.relative_to(repo_root).as_posix()}: symlink directory forbidden")
            continue
        for svg_p in sorted(base_dir.rglob("*.svg")):
            rel_sub = svg_p.relative_to(base_dir).as_posix()
            confined, p_err = _resolve_confined_manifest_path(
                base_dir, rel_sub, svg_p.relative_to(repo_root).as_posix()
            )
            if p_err is not None or confined is None:
                errors.append(p_err or f"{svg_p.relative_to(repo_root).as_posix()}: unconfined SVG")
                continue
            errors.extend(_audit_caliber_svg(confined, repo_root, require_mlhvz=require_mlhvz))

    # 7. docs/brand/brand-manifest.json parity (confined paths, SVGs, Play Store PNG chunks, Android icons)
    if manifest_json_path.is_symlink() or not manifest_json_path.is_file():
        errors.append("docs/brand/brand-manifest.json: missing or symlinked brand manifest")
        return errors
    try:
        bm = json.loads(manifest_json_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return errors + [f"docs/brand/brand-manifest.json: invalid JSON ({exc})"]

    if bm.get("geometry") != "caliber-v1":
        errors.append(f"docs/brand/brand-manifest.json: geometry={bm.get('geometry')!r} != 'caliber-v1'")

    ct_entry = (bm.get("first_party") or {}).get("chaosterminal")
    if not isinstance(ct_entry, dict):
        errors.append("docs/brand/brand-manifest.json: missing first_party.chaosterminal")
        return errors

    listed_svgs: set[str] = set()
    for key, asset in (ct_entry.get("assets") or {}).items():
        if not isinstance(asset, dict):
            errors.append(f"docs/brand/brand-manifest.json: invalid asset entry {key!r}")
            continue
        rel_p = str(asset.get("path") or "")
        listed_svgs.add(rel_p)
        target, p_err = _resolve_confined_manifest_path(
            brand_dir, rel_p, f"docs/brand/brand-manifest.json:assets.{key}"
        )
        if p_err is not None or target is None:
            errors.append(p_err or f"docs/brand/brand-manifest.json: invalid asset {key}")
            continue
        raw = target.read_bytes()
        if hashlib.sha256(raw).hexdigest() != asset.get("sha256"):
            errors.append(f"docs/brand/brand-manifest.json: sha256 mismatch for docs/brand/{rel_p}")
        try:
            decoded = raw.decode("utf-8")
            vb = None if _CALIBER_XML_DOCTYPE_RE.search(decoded) else ET.fromstring(decoded).attrib.get("viewBox")
        except (UnicodeError, ET.ParseError):
            vb = None
        if vb != asset.get("viewBox"):
            errors.append(f"docs/brand/brand-manifest.json: viewBox mismatch for docs/brand/{rel_p}")

    disk_svgs = (
        {p.relative_to(brand_dir).as_posix() for p in brand_dir.rglob("*.svg")}
        if brand_dir.is_dir()
        else set()
    )
    for extra in sorted(disk_svgs - listed_svgs):
        errors.append(f"docs/brand/brand-manifest.json: unlisted brand SVG docs/brand/{extra}")

    for key, raster in (ct_entry.get("raster_assets") or {}).items():
        if not isinstance(raster, dict):
            errors.append(f"docs/brand/brand-manifest.json: invalid raster entry {key!r}")
            continue
        rel_p = str(raster.get("path") or "")
        target, p_err = _resolve_confined_manifest_path(
            brand_dir, rel_p, f"docs/brand/brand-manifest.json:raster_assets.{key}"
        )
        if p_err is not None or target is None:
            errors.append(p_err or f"docs/brand/brand-manifest.json: invalid raster {key}")
            continue
        raw = target.read_bytes()
        if hashlib.sha256(raw).hexdigest() != raster.get("sha256"):
            errors.append(f"docs/brand/brand-manifest.json: sha256 mismatch for docs/brand/{rel_p}")
        errors.extend(_validate_opaque_512_rgb_png(raw, f"docs/brand/{rel_p}"))

    for key, icon_entry in (ct_entry.get("android_icons") or {}).items():
        if not isinstance(icon_entry, dict):
            errors.append(f"docs/brand/brand-manifest.json: invalid android_icons entry {key!r}")
            continue
        rel_p = str(icon_entry.get("path") or "")
        target, p_err = _resolve_confined_manifest_path(
            repo_root, rel_p, f"docs/brand/brand-manifest.json:android_icons.{key}"
        )
        if p_err is not None or target is None:
            errors.append(p_err or f"docs/brand/brand-manifest.json: invalid android_icons {key}")
            continue
        if hashlib.sha256(target.read_bytes()).hexdigest() != icon_entry.get("sha256"):
            errors.append(f"docs/brand/brand-manifest.json: sha256 mismatch for {rel_p}")

    # 8. Caliber v2.0 DayNight XML styles, 0% #005596 Sapphire & live auth/PKCE theme parity
    if am_root is not None:
        oauth_act = am_root.find(f".//activity[@{ans}name='.OAuthRedirectActivity']")
        if oauth_act is None:
            errors.append("android-app/src/main/AndroidManifest.xml: missing .OAuthRedirectActivity")
        else:
            cfg = oauth_act.attrib.get(f"{ans}configChanges", "")
            if "uiMode" not in [tok.strip() for tok in cfg.split("|")]:
                errors.append(
                    "android-app/src/main/AndroidManifest.xml: .OAuthRedirectActivity missing uiMode in android:configChanges"
                )

    colors_xml_rel = "android-app/src/main/res/values/colors.xml"
    colors_root, colors_errs = _parse_android_xml_strict(res_dir / "values" / "colors.xml", colors_xml_rel)
    errors.extend(colors_errs)
    if colors_root is not None:
        color_map = {
            el.attrib.get("name", ""): (el.text or "").strip().upper()
            for el in colors_root.findall("color")
        }
        expected_light_tokens = {
            "caliber_canvas": "#FFFFFF",
            "caliber_wash": "#F2F7FC",
            "caliber_elevated_light": "#F8FAFC",
            "caliber_keyline": "#CBD5E1",
            "caliber_ink": "#181D27",
        }
        for tname, tval in expected_light_tokens.items():
            if color_map.get(tname) != tval:
                errors.append(f"{colors_xml_rel}: {tname} must be {tval} (got {color_map.get(tname)!r})")
        for cname, cval in sorted(color_map.items()):
            for bad_hex in sorted(_CALIBER_FORBIDDEN_HEXES & _extract_caliber_hexes(cval)):
                errors.append(f"{colors_xml_rel}: forbidden hex {bad_hex} on color {cname}")

    for extra_colors in sorted(res_dir.glob("values*/colors.xml")):
        if extra_colors.parent.name == "values":
            continue
        erel = extra_colors.relative_to(repo_root).as_posix()
        eroot, eerrs = _parse_android_xml_strict(extra_colors, erel)
        errors.extend(eerrs)
        if eroot is not None:
            for cel in eroot.findall("color"):
                cval = (cel.text or "").strip().upper()
                for bad_hex in sorted(_CALIBER_FORBIDDEN_HEXES & _extract_caliber_hexes(cval)):
                    errors.append(f"{erel}: forbidden hex {bad_hex} on color {cel.attrib.get('name', '')}")

    for style_rel, expect_light_bars, expect_text_primary, expect_text_secondary in (
        ("android-app/src/main/res/values/styles.xml", "true", "@color/caliber_ink", "@color/caliber_muted_light"),
        ("android-app/src/main/res/values-night/styles.xml", "false", "@color/caliber_white", "@color/caliber_muted"),
    ):
        s_root, s_errs = _parse_android_xml_strict(repo_root / style_rel, style_rel)
        errors.extend(s_errs)
        if s_root is None:
            continue
        for any_style in s_root.findall("./style"):
            for any_item in any_style.findall("item"):
                for bad_hex in sorted(_CALIBER_FORBIDDEN_HEXES & _extract_caliber_hexes((any_item.text or "").strip())):
                    errors.append(
                        f"{style_rel}: forbidden hex {bad_hex} on {any_style.attrib.get('name', '')}/{any_item.attrib.get('name', '')}"
                    )
        s_el = s_root.find("./style[@name='Theme.ChaosTerm.Caliber']")
        if s_el is None:
            errors.append(f"{style_rel}: missing Theme.ChaosTerm.Caliber style")
            continue
        s_items = {el.attrib.get("name", ""): (el.text or "").strip() for el in s_el.findall("item")}
        for req_name, req_val in (
            ("android:textColorPrimary", expect_text_primary),
            ("android:textColorSecondary", expect_text_secondary),
            ("android:windowLightStatusBar", expect_light_bars),
            ("android:windowLightNavigationBar", expect_light_bars),
        ):
            if s_items.get(req_name) != req_val:
                errors.append(f"{style_rel}: {req_name}={s_items.get(req_name)!r} != {req_val!r}")

    def _read_java_confined(rel_path: str) -> str | None:
        target, p_err = _resolve_confined_manifest_path(repo_root, rel_path, rel_path)
        if p_err is not None or target is None:
            errors.append(p_err or f"{rel_path}: missing or symlinked")
            return None
        try:
            return _strip_java_comments_preserving_lines(target.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{rel_path}: unreadable UTF-8 Java source ({exc})")
            return None

    java_ui_rel = "android-app/src/main/java"
    java_ui_dir = repo_root / java_ui_rel
    sapphire_java_re = re.compile(r"(?:#|0[xX])(?:[0-9A-Fa-f]{2})?005596(?:[0-9A-Fa-f]{2})?(?![0-9A-Fa-f])")
    if java_ui_dir.is_symlink() or not java_ui_dir.is_dir():
        errors.append(f"{java_ui_rel}: missing or symlinked Java UI directory")
    else:
        for anc in (repo_root / "android-app", repo_root / "android-app" / "src", repo_root / "android-app" / "src" / "main"):
            if anc.is_symlink():
                errors.append(f"{anc.relative_to(repo_root).as_posix()}: symlinked ancestor forbidden")
                return errors
        for jf in sorted(java_ui_dir.rglob("*.java")):
            jrel = jf.relative_to(repo_root).as_posix()
            jcode = _read_java_confined(jrel)
            if jcode is not None and sapphire_java_re.search(jcode):
                errors.append(f"{jrel}: forbidden Krypton Sapphire #005596 detected")

        pkg_rel = "android-app/src/main/java/io/shafthq/chaosterm/android"
        acode = _read_java_confined(f"{pkg_rel}/AuthAndLockScreensController.java")
        if acode is not None and "ThemePalette.DARK" in acode:
            errors.append("AuthAndLockScreensController.java: hardcoded ThemePalette.DARK forbidden; use ThemePalette.resolve(...)")

        pcode = _read_java_confined(f"{pkg_rel}/OidcPkceAuthManager.java")
        if pcode is not None:
            if re.search(r"\b0[xX][0-9A-Fa-f]{2}0[fF]172[aA]\b", pcode):
                errors.append("OidcPkceAuthManager.java: hardcoded 0xFF0F172A Custom Tabs toolbar color forbidden")
            if "androidx.browser.customtabs.extra.COLOR_SCHEME" not in pcode:
                errors.append("OidcPkceAuthManager.java: missing Custom Tabs COLOR_SCHEME extra")

        ocode = _read_java_confined(f"{pkg_rel}/OAuthRedirectActivity.java")
        if ocode is not None:
            if "onConfigurationChanged(Configuration" not in ocode:
                errors.append("OAuthRedirectActivity.java: missing onConfigurationChanged live re-theme handler")
            if "applySystemBars(" not in ocode:
                errors.append("OAuthRedirectActivity.java: missing applySystemBars() call")
            if re.search(r"\brecreate\s*\(", ocode):
                errors.append("OAuthRedirectActivity.java: Activity.recreate() forbidden during PKCE flow")

        errors.extend(_check_caliber_v2_chrome_invariants(pkg_rel, _read_java_confined))

    errors.extend(_check_caliber_duo_assets(repo_root))
    return errors


def _wcag_contrast_ratio(argb1: int, argb2: int) -> float:
    def _rel_lum(argb: int) -> float:
        def _lin(ch: int) -> float:
            x = (ch & 0xFF) / 255.0
            return x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4

        return (
            0.2126 * _lin(argb >> 16)
            + 0.7152 * _lin(argb >> 8)
            + 0.0722 * _lin(argb)
        )

    l1 = _rel_lum(argb1)
    l2 = _rel_lum(argb2)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _check_caliber_v2_chrome_invariants(pkg_rel: str, read_java_confined) -> list[str]:
    """Enforce Cycle 5 Caliber v2.0 mature chrome, zero-duplicate drawer, contrast & 48dp X gates."""
    errors: list[str] = []
    file_cache: dict[str, str | None] = {}

    def _read_cached(fname: str) -> str | None:
        if fname not in file_cache:
            file_cache[fname] = read_java_confined(f"{pkg_rel}/{fname}")
        return file_cache[fname]

    # 1. VerticalTabDrawerView: zero duplicate Local Shell controls, legacy header/legend, neutral borders.
    drawer_code = _read_cached("VerticalTabDrawerView.java")
    if drawer_code is not None:
        drawer_no_str = _strip_java_comments_and_strings_preserving_lines(drawer_code)
        for bad_str in ("LOCAL DEVICE", "+ Open Local Shell"):
            if f'"{bad_str}"' in drawer_code:
                errors.append(f"VerticalTabDrawerView.java: forbidden legacy UI string {bad_str!r}")
        for bad_sym in ("statusLegendRow", "createLegendToken", "countPillView"):
            if re.search(rf"\b{bad_sym}\b", drawer_no_str):
                errors.append(f"VerticalTabDrawerView.java: forbidden legacy drawer symbol {bad_sym!r}")
        local_calls = len(re.findall(r"\bcallback\s*\.\s*onNewLocalTerminal\s*\(\s*\)", drawer_no_str))
        if local_calls != 1:
            errors.append(
                f"VerticalTabDrawerView.java: expected exactly 1 callback.onNewLocalTerminal() call, found {local_calls}"
            )
        quick_calls = len(re.findall(r"\bcallback\s*\.\s*onQuickNewTerminal\s*\(\s*\)", drawer_no_str))
        if quick_calls != 1:
            errors.append(
                f"VerticalTabDrawerView.java: expected exactly 1 callback.onQuickNewTerminal() call, found {quick_calls}"
            )
        for bg_var in ("needsInputJumpBg", "newLocalBtnBg"):
            stroke_calls: list[str] = []
            for m_st in re.finditer(rf"\b{bg_var}\s*\.\s*setStroke\s*\(", drawer_no_str):
                idx = m_st.end()
                depth = 1
                while idx < len(drawer_no_str) and depth > 0:
                    ch = drawer_no_str[idx]
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                    idx += 1
                stroke_calls.append(drawer_no_str[m_st.end() : idx - 1] if depth == 0 else "<unclosed>")
            if len(stroke_calls) < 2:
                errors.append(
                    f"VerticalTabDrawerView.java: expected >= 2 {bg_var}.setStroke(...) calls, found {len(stroke_calls)}"
                )
            for stroke_args in stroke_calls:
                if not re.fullmatch(r"\s*dp\s*\(\s*1\s*\)\s*,\s*(?:theme|next)\s*\.\s*border\s*", stroke_args):
                    errors.append(
                        f"VerticalTabDrawerView.java: {bg_var}.setStroke({stroke_args.strip()}) must use dp(1), theme|next.border"
                    )

    # 2. ThemePalette.DARK: SC 1.4.11 >= 3.0:1 jumpPillFill/border contrast & AA >= 4.5:1 pill text.
    tp_code = _read_cached("ThemePalette.java")
    if tp_code is not None:
        m_dark = re.search(
            r"\bpublic\s+static\s+final\s+ThemePalette\s+DARK\s*=\s*new\s+ThemePalette\s*\(([^;]+)\)\s*;",
            tp_code,
        )
        if not m_dark:
            errors.append("ThemePalette.java: missing ThemePalette.DARK initializer")
        else:
            dark_args = [a.strip() for a in m_dark.group(1).split(",") if a.strip()]
            if len(dark_args) != 28:
                errors.append(f"ThemePalette.java: ThemePalette.DARK arity {len(dark_args)} != 28")
            else:
                parsed_dark: dict[str, int] = {}
                for name, idx in (
                    ("bgVoid", 1),
                    ("bgCarbon", 2),
                    ("bgElevated", 3),
                    ("border", 4),
                    ("modOffBorder", 5),
                    ("rawCyanTint", 8),
                    ("jumpPillFill", 12),
                    ("jumpPillText", 13),
                ):
                    hm = re.fullmatch(r"0[xX]([0-9A-Fa-f]{8})", dark_args[idx])
                    if not hm:
                        errors.append(f"ThemePalette.java: DARK.{name} is not an 8-hex ARGB literal ({dark_args[idx]!r})")
                    else:
                        val = int(hm.group(1), 16)
                        if ((val >> 24) & 0xFF) != 0xFF:
                            errors.append(f"ThemePalette.java: DARK.{name} must be opaque (0xFFxxxxxx)")
                        else:
                            parsed_dark[name] = val
                dark_surfaces = ("bgVoid", "bgCarbon", "bgElevated", "rawCyanTint")
                if "jumpPillFill" in parsed_dark:
                    fill = parsed_dark["jumpPillFill"]
                    for surf in dark_surfaces:
                        if surf in parsed_dark:
                            ratio = _wcag_contrast_ratio(fill, parsed_dark[surf])
                            if ratio < 3.0:
                                errors.append(
                                    f"ThemePalette.java: DARK.jumpPillFill contrast vs {surf} = {ratio:.2f}:1 < 3.0:1 (SC 1.4.11)"
                                )
                    text_ratio = _wcag_contrast_ratio(0xFFFFFFFF, fill)
                    if text_ratio < 4.5:
                        errors.append(
                            f"ThemePalette.java: #FFFFFF text on DARK.jumpPillFill = {text_ratio:.2f}:1 < 4.5:1 (AA)"
                        )
                    if "jumpPillText" in parsed_dark:
                        pill_text_ratio = _wcag_contrast_ratio(parsed_dark["jumpPillText"], fill)
                        if pill_text_ratio < 4.5:
                            errors.append(
                                f"ThemePalette.java: DARK.jumpPillText on DARK.jumpPillFill = {pill_text_ratio:.2f}:1 < 4.5:1 (AA)"
                            )
                for bname in ("border", "modOffBorder"):
                    if bname in parsed_dark:
                        for surf in dark_surfaces:
                            if surf in parsed_dark:
                                bratio = _wcag_contrast_ratio(parsed_dark[bname], parsed_dark[surf])
                                if bratio < 3.0:
                                    errors.append(
                                        f"ThemePalette.java: DARK.{bname} contrast vs {surf} = {bratio:.2f}:1 < 3.0:1 (SC 1.4.11)"
                                    )

    # 3. TerminalKeyDockController: 3-size chrome typography (14f / 12.5f / 11f; 16f icon glyphs).
    dock_code = _read_cached("TerminalKeyDockController.java")
    if dock_code is not None:
        dock_no_str = _strip_java_comments_and_strings_preserving_lines(dock_code)
        allowed_chrome = {"11f", "12.5f", "14f"}
        icon_views = {"lineAttachBtn", "removeBtn"}
        sz_count = 0
        for m_sz in re.finditer(
            r"(?:([A-Za-z0-9_.\[\]]+)\s*\.\s*|\)\s*\.\s*|(?<![A-Za-z0-9_.]))setTextSize\s*\(([^)]+)\)",
            dock_no_str,
        ):
            sz_count += 1
            view_name = m_sz.group(1) or "<expr>"
            bare_name = view_name.rsplit(".", 1)[-1]
            raw_args = [p.strip() for p in m_sz.group(2).split(",")]
            if len(raw_args) != 2 or raw_args[0] != "TypedValue.COMPLEX_UNIT_SP":
                errors.append(
                    f"TerminalKeyDockController.java: {view_name}.setTextSize({m_sz.group(2).strip()}) "
                    "must use (TypedValue.COMPLEX_UNIT_SP, <size>)"
                )
                continue
            sz_val = raw_args[1]
            if bare_name in icon_views:
                if sz_val != "16f":
                    errors.append(
                        f"TerminalKeyDockController.java: icon glyph {view_name}.setTextSize={sz_val} != 16f"
                    )
            elif sz_val not in allowed_chrome:
                errors.append(
                    f"TerminalKeyDockController.java: off-scale chrome size {sz_val} on {view_name} "
                    "(allowed: 11f, 12.5f, 14f)"
                )
        if sz_count == 0:
            errors.append("TerminalKeyDockController.java: expected at least one setTextSize call")

    # 4. Explicit 48dp X dismiss buttons across TerminalUiKit and C3 sheets.
    uikit_code = _read_cached("TerminalUiKit.java")
    if uikit_code is not None:
        m_touch = re.search(r"\bstatic\s+final\s+int\s+MIN_TOUCH_TARGET_DP\s*=\s*(\d+)\s*;", uikit_code)
        if not m_touch or int(m_touch.group(1)) < 48:
            errors.append("TerminalUiKit.java: MIN_TOUCH_TARGET_DP must be >= 48")
        if not re.search(
            r'createTopBarIconButton\s*\(\s*context\s*,\s*"✕"\s*,\s*closeColor\s*,\s*closeContentDesc\s*\)',
            uikit_code,
        ):
            errors.append('TerminalUiKit.java: createModalHeaderRow must render "✕" via createTopBarIconButton')
        if not re.search(
            r"int\s+btnSize\s*=\s*dp\s*\(\s*context\s*,\s*MIN_TOUCH_TARGET_DP\s*\)\s*;[\s\S]{0,400}?"
            r"headerRow\s*\.\s*addView\s*\(\s*closeBtn\s*,\s*new\s+LinearLayout\.LayoutParams\s*\(\s*btnSize\s*,\s*btnSize\s*\)\s*\)",
            uikit_code,
        ):
            errors.append("TerminalUiKit.java: createModalHeaderRow closeBtn must be MIN_TOUCH_TARGET_DP x MIN_TOUCH_TARGET_DP")

    shared_modal_descs: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("AguiInterruptApprovalSheet.java", ("Close approval sheet",)),
        ("OverlayInspectorSheet.java", ("Close overlay inspector",)),
        ("ReviewConfirmSheet.java", ("Close review confirmation",)),
        ("TerminalKeyDockController.java", ("Close attachment options", "Close attachment preview")),
        (
            "TerminalCopySheetController.java",
            ("Close rename session dialog", "Close custom terminal dialog"),
        ),
    )
    copy_code = _read_cached("TerminalCopySheetController.java")
    for fname, descs in shared_modal_descs:
        src = _read_cached(fname)
        if src is None:
            continue
        for desc in descs:
            if not re.search(
                rf'createModalHeaderRow\s*\((?:(?!createModalHeaderRow\s*\()[^;]){{0,600}}?"{re.escape(desc)}"',
                src,
            ):
                errors.append(f"{fname}: missing createModalHeaderRow dismiss button {desc!r}")

    # 5. Unified single-sheet Caliber v2.1 Session Actions Menu (#325): zero nested stock AlertDialogs.
    if drawer_code is not None:
        if "Theme_Material_Dialog_Alert" in drawer_code or "Theme_Material_Light_Dialog_Alert" in drawer_code:
            errors.append("VerticalTabDrawerView.java: forbidden stock Theme_Material_Dialog_Alert in session drawer")
        if '"Close Session"' in drawer_code or '"Rename Session"' in drawer_code:
            errors.append("VerticalTabDrawerView.java: forbidden legacy nested session dialog items")
        if not re.search(r"\bcallback\s*\.\s*onSessionActionsRequested\s*\(\s*session\s*\)", drawer_code):
            errors.append("VerticalTabDrawerView.java: must delegate session actions to callback.onSessionActionsRequested(session)")

    if copy_code is not None:
        if '"Kill Terminal"' in copy_code or '"Detach Only"' in copy_code:
            errors.append("TerminalCopySheetController.java: forbidden legacy stock stop-session dialog labels")
        if not re.search(r"\bvoid\s+showSessionActionsSheet\s*\(", copy_code):
            errors.append("TerminalCopySheetController.java: missing unified showSessionActionsSheet()")
        if "dismissSoftKeyboardBeforeModal();" not in copy_code:
            errors.append("TerminalCopySheetController.java: showSessionActionsSheet must auto-dismiss IME")
        if "SOFT_INPUT_STATE_ALWAYS_HIDDEN" not in copy_code:
            errors.append("TerminalCopySheetController.java: showSessionActionsSheet must set SOFT_INPUT_STATE_ALWAYS_HIDDEN")

    # 6. Caliber v2.1 0ms FrequencyZeroGate, [P01]..[P04] <= 400ms shell budget, & 60/30/10 restraint (#314).
    motion_code = _read_cached("caliber/CaliberTerminalMotion.java")
    if motion_code is not None:
        for req_tok in ("HIGH_FREQ_DURATION_MS = 0L", "SIGWINCH_COUNT = 0", "PRIMARY_CTA_MAX = 1"):
            if req_tok not in motion_code:
                errors.append(f"caliber/CaliberTerminalMotion.java: missing Caliber v2.1 invariant {req_tok!r}")
    comp_code = _read_cached("caliber/CaliberTerminalComponents.java")
    if comp_code is not None:
        if "CACHED_SHELL_MS = 0L" not in comp_code:
            errors.append("caliber/CaliberTerminalComponents.java: missing [P01] CACHED_SHELL_MS = 0L")
        m_fanout = re.search(r"\bLAUNCH_FANOUT_MAX_MS\s*=\s*(\d+)L\s*;", comp_code)
        if not m_fanout or int(m_fanout.group(1)) > 400:
            errors.append("caliber/CaliberTerminalComponents.java: [P04] LAUNCH_FANOUT_MAX_MS must be <= 400L")

    if copy_code is not None:
        for desc in (
            "Close context menu",
            "Close paste preview",
            "Close multi-line copy",
            "Close agent question",
        ):
            if not re.search(
                rf'\b(?P<btn>[A-Za-z_]\w*)\s*=\s*TerminalUiKit\s*\.\s*createTopBarIconButton\s*\(\s*'
                rf'activity\s*,\s*"✕"\s*,\s*[^,()]+(?:\([^)]*\))?\s*,\s*"{re.escape(desc)}"\s*\)'
                rf'(?:(?!createTopBarIconButton\s*\()[\s\S]){{0,400}}?'
                rf'\baddView\s*\(\s*(?P=btn)\s*,\s*'
                rf'new\s+LinearLayout\.LayoutParams\s*\(\s*dp\s*\(\s*48\s*\)\s*,\s*dp\s*\(\s*48\s*\)\s*\)\s*\)',
                copy_code,
            ):
                errors.append(f'TerminalCopySheetController.java: missing 48dp "✕" dismiss button {desc!r}')

    return errors


def _read_woff2_u128(buf: bytes, pos: int) -> tuple[int, int]:
    acc = 0
    for i in range(5):
        if pos >= len(buf):
            raise ValueError("truncated UIntBase128 in WOFF2 table directory")
        byte = buf[pos]
        pos += 1
        if i == 0 and byte == 0x80:
            raise ValueError("non-minimal leading 0x80 in UIntBase128")
        if i == 4 and (byte & 0x80):
            raise ValueError("UIntBase128 exceeds 5 bytes")
        if i == 4 and acc > 0x01FFFFFF:
            raise ValueError("UIntBase128 overflows uint32")
        acc = (acc << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            return acc, pos
    raise ValueError("overflow UIntBase128 in WOFF2 table directory")


def _validate_woff2_bytes(raw: bytes) -> str | None:
    if len(raw) < 48 or len(raw) % 4 != 0:
        return f"invalid WOFF2 size/alignment ({len(raw)} B)"
    (
        sig,
        flavor,
        hdr_len,
        num_tables,
        reserved,
        sfnt_sz,
        comp_sz,
        _maj_ver,
        _min_ver,
        meta_off,
        meta_len,
        _meta_orig_len,
        priv_off,
        priv_len,
    ) = struct.unpack(">4sIIHHIIHHIIIII", raw[:48])
    if (
        sig != b"wOF2"
        or flavor not in (0x00010000, 0x4F54544F)
        or hdr_len != len(raw)
        or reserved != 0
        or num_tables == 0
        or sfnt_sz == 0
        or comp_sz == 0
    ):
        return "invalid WOFF2 header"
    off = 48
    try:
        for _ in range(num_tables):
            if off >= len(raw):
                return "truncated WOFF2 table directory"
            flags = raw[off]
            off += 1
            tag = flags & 0x3F
            if tag == 0x3F:
                if off + 4 > len(raw):
                    return "truncated WOFF2 custom table tag"
                off += 4
            _orig_len, off = _read_woff2_u128(raw, off)
            tv = (flags >> 6) & 3
            if (tag in (10, 11) and tv != 3) or (tag not in (10, 11) and tv != 0):
                _xform_len, off = _read_woff2_u128(raw, off)
    except ValueError as exc:
        return str(exc)
    stream_end = off + comp_sz
    if stream_end > len(raw):
        return f"WOFF2 compressed stream exceeds file ({stream_end} > {len(raw)})"
    if (meta_off == 0) != (meta_len == 0) or (priv_off == 0) != (priv_len == 0):
        return "WOFF2 metadata/private offset must be 0 iff length is 0"
    if (meta_len == 0) != (_meta_orig_len == 0):
        return "WOFF2 metaOrigLength must be 0 iff metaLength is 0"
    cur = stream_end
    for sec_name, sec_off, sec_len in (("metadata", meta_off, meta_len), ("private", priv_off, priv_len)):
        if sec_len == 0:
            continue
        if sec_off % 4 != 0 or sec_off < cur or sec_off - cur > 3 or any(b != 0 for b in raw[cur:sec_off]):
            return f"WOFF2 {sec_name} alignment/gap padding invalid"
        if sec_off + sec_len > len(raw):
            return f"WOFF2 {sec_name} block out of bounds"
        cur = sec_off + sec_len
    pad = len(raw) - cur
    if pad < 0 or pad > 3 or any(b != 0 for b in raw[cur:]):
        return "invalid WOFF2 trailing padding"
    return None


def _is_safe_woff2_name(val: object) -> bool:
    return isinstance(val, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.woff2", val))


def _iter_font_face_blocks(css_clean: str) -> tuple[list[str], str | None]:
    """Quote-aware extractor for @font-face { ... } blocks."""
    blocks: list[str] = []
    pos = 0
    for m in re.finditer(r"@font-face\b", css_clean, re.I):
        if m.start() < pos:
            continue
        brace_idx = css_clean.find("{", m.end())
        if brace_idx == -1 or css_clean[m.end():brace_idx].strip():
            return [], "malformed @font-face block header"
        i = brace_idx + 1
        depth = 1
        while i < len(css_clean) and depth > 0:
            ch = css_clean[i]
            if ch in ("'", '"'):
                q = ch
                i += 1
                while i < len(css_clean) and css_clean[i] != q:
                    i += 1
                if i >= len(css_clean):
                    return [], f"unclosed CSS string {q}"
                i += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(css_clean[brace_idx + 1 : i])
                    pos = i + 1
                    break
            i += 1
        if depth != 0:
            return [], "unclosed @font-face block"
    return blocks, None


_ROOT_SELECTOR_RE = re.compile(r"(?i)(?<![:\\]):root(?=$|[\s.:#\[),+>~])")
_CSS_GROUPING_AT_RULE_RE = re.compile(r"(?i)^@(?:media|supports|layer|container|scope|starting-style)\b")
_CSS_IMPORTANT_RE = re.compile(r"\s*!\s*important\s*$", re.I)


def _strip_css_quoted(text: str) -> str:
    """Replace quoted CSS string contents with empty quotes so selector regexes ignore strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            out.append(quote + quote)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level_csv(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    stack: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch in ("(", "["):
            stack.append(ch)
        elif ch == ")" and stack and stack[-1] == "(":
            stack.pop()
        elif ch == "]" and stack and stack[-1] == "[":
            stack.pop()
        elif ch == "," and not stack:
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    parts.append(text[start:].strip())
    return parts


def _is_jetbrains_mono_first_token(raw_val: str) -> bool:
    val = _CSS_IMPORTANT_RE.sub("", raw_val).strip()
    if not val:
        return False
    first_tok = _split_top_level_csv(val)[0].strip()
    return first_tok in ("'JetBrains Mono'", '"JetBrains Mono"')


def _record_mono_decl(raw_decl: str, mono_decls: list[tuple[str, bool]]) -> None:
    colon = raw_decl.find(":")
    if colon == -1:
        return
    if raw_decl[:colon].strip() != "--caliber-font-mono":
        return
    raw_val = raw_decl[colon + 1 :].strip()
    is_imp = bool(_CSS_IMPORTANT_RE.search(raw_val))
    mono_decls.append((raw_val, is_imp))


def _has_root_mono_jetbrains_declaration(css_clean: str) -> bool:
    """Strict quote-aware delimiter-stack scanner verifying :root --caliber-font-mono preserves 'JetBrains Mono'."""
    block_stack: list[tuple[str, bool, bool]] = []  # (kind, in_root_scope, is_top_level_unconditional_root)
    paren_stack: list[str] = []
    header_buf: list[str] = []
    decl_buf: list[str] = []
    top_root_decls: list[tuple[str, bool]] = []
    any_root_scope_decls: list[tuple[str, bool]] = []

    def _in_decl_scope() -> bool:
        if not block_stack:
            return False
        kind, in_root, _ = block_stack[-1]
        return kind == "rule" or (kind == "group" and in_root)

    def _flush_decl() -> None:
        if not block_stack or not decl_buf:
            decl_buf.clear()
            return
        raw_decl = "".join(decl_buf)
        decl_buf.clear()
        kind, in_root, is_top_root = block_stack[-1]
        if not in_root or kind not in ("rule", "group"):
            return
        _record_mono_decl(raw_decl, any_root_scope_decls)
        if is_top_root:
            _record_mono_decl(raw_decl, top_root_decls)

    i = 0
    n = len(css_clean)
    while i < n:
        ch = css_clean[i]
        if ch in ("'", '"'):
            quote = ch
            lit_start = i
            i += 1
            while i < n:
                c = css_clean[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            else:
                return False
            lit = css_clean[lit_start:i]
            if _in_decl_scope():
                decl_buf.append(lit)
            else:
                header_buf.append(lit)
            continue
        if ch in ("(", "["):
            paren_stack.append(ch)
            if _in_decl_scope():
                decl_buf.append(ch)
            else:
                header_buf.append(ch)
            i += 1
            continue
        if ch in (")", "]"):
            expected = "(" if ch == ")" else "["
            if not paren_stack or paren_stack[-1] != expected:
                return False
            paren_stack.pop()
            if _in_decl_scope():
                decl_buf.append(ch)
            else:
                header_buf.append(ch)
            i += 1
            continue
        if paren_stack:
            if _in_decl_scope():
                decl_buf.append(ch)
            else:
                header_buf.append(ch)
            i += 1
            continue
        if ch == "{":
            if _in_decl_scope():
                # Nested rule or grouping at-rule inside a rule / :root-scoped group.
                raw_hdr = "".join(decl_buf).strip()
                decl_buf.clear()
                parent_in_root = block_stack[-1][1]
                hdr_unq = _strip_css_quoted(raw_hdr)
                if _CSS_GROUPING_AT_RULE_RE.match(hdr_unq):
                    scope_root = hdr_unq.lower().startswith("@scope") and bool(_ROOT_SELECTOR_RE.search(hdr_unq))
                    block_stack.append(("group", parent_in_root or scope_root, False))
                elif hdr_unq.startswith("@"):
                    block_stack.append(("other_at", False, False))
                else:
                    nested_root = parent_in_root or bool(_ROOT_SELECTOR_RE.search(hdr_unq))
                    block_stack.append(("rule", nested_root, False))
            else:
                raw_hdr = "".join(header_buf).strip()
                header_buf.clear()
                hdr_unq = _strip_css_quoted(raw_hdr)
                if _CSS_GROUPING_AT_RULE_RE.match(hdr_unq):
                    scope_root = hdr_unq.lower().startswith("@scope") and bool(_ROOT_SELECTOR_RE.search(hdr_unq))
                    block_stack.append(("group", scope_root, False))
                elif hdr_unq.startswith("@"):
                    block_stack.append(("other_at", False, False))
                else:
                    matches_root = bool(_ROOT_SELECTOR_RE.search(hdr_unq))
                    is_uncond_top = not block_stack and matches_root
                    block_stack.append(("rule", matches_root, is_uncond_top))
            i += 1
            continue
        if ch == "}":
            if not block_stack:
                return False
            _flush_decl()
            header_buf.clear()
            block_stack.pop()
            i += 1
            continue
        if ch == ";":
            if _in_decl_scope():
                _flush_decl()
            else:
                header_buf.clear()
            i += 1
            continue
        if _in_decl_scope():
            decl_buf.append(ch)
        else:
            header_buf.append(ch)
        i += 1

    if block_stack or paren_stack or not top_root_decls:
        return False
    # Every :root-scoped declaration (including @media/@supports/@layer, nested `&`, and compound selectors)
    # must preserve 'JetBrains Mono' so no conditional/important override can swap the mono token.
    if not all(_is_jetbrains_mono_first_token(val) for val, _ in any_root_scope_decls):
        return False
    imp_vals = [val for val, is_imp in top_root_decls if is_imp]
    effective_val = imp_vals[-1] if imp_vals else top_root_decls[-1][0]
    return _is_jetbrains_mono_first_token(effective_val)


def _check_caliber_duo_assets(repo_root: Path) -> list[str]:
    """Audit Caliber Duo v1.0.0 assets under assets/brand/ and assets/fonts/caliber-duo/ when present."""
    errors: list[str] = []
    assets_dir = repo_root / "assets"
    if assets_dir.is_symlink():
        return ["assets: symlink directory forbidden"]

    assets_brand_dir = assets_dir / "brand"
    if assets_brand_dir.is_symlink():
        errors.append("assets/brand: symlink directory forbidden")
    elif assets_brand_dir.is_dir():
        for entry in sorted(assets_brand_dir.rglob("*")):
            if entry.is_symlink() or entry.suffix.casefold() == ".svg":
                if entry.is_dir() and not entry.is_symlink():
                    continue
                rel_sub = entry.relative_to(assets_brand_dir).as_posix()
                rel_full = entry.relative_to(repo_root).as_posix()
                confined, p_err = _resolve_confined_manifest_path(assets_brand_dir, rel_sub, rel_full)
                if p_err is not None or confined is None:
                    errors.append(p_err or f"{rel_full}: unconfined SVG")
                    continue
                errors.extend(_audit_caliber_svg(confined, repo_root, require_mlhvz=True))
                if entry.name.casefold().startswith("chaos-terminal-lockup-"):
                    try:
                        raw_svg = confined.read_text(encoding="utf-8")
                        el = None if _CALIBER_XML_DOCTYPE_RE.search(raw_svg) else ET.fromstring(raw_svg)
                    except (OSError, UnicodeError, ET.ParseError):
                        el = None
                    if el is not None and el.attrib.get("aria-label") != "Chaos Terminal":
                        errors.append(
                            f"{rel_full}: aria-label={el.attrib.get('aria-label')!r} != 'Chaos Terminal'"
                        )

    fonts_parent = assets_dir / "fonts"
    if fonts_parent.is_symlink():
        return errors + ["assets/fonts: symlink ancestor forbidden"]
    fonts_dir = fonts_parent / "caliber-duo"
    if fonts_dir.is_symlink():
        return errors + ["assets/fonts/caliber-duo: symlink directory forbidden"]
    if not fonts_dir.is_dir():
        return errors

    mf_rel = "assets/fonts/caliber-duo/caliber-duo-font-manifest.json"
    mf_path, mf_err = _resolve_confined_manifest_path(fonts_dir, "caliber-duo-font-manifest.json", mf_rel)
    if mf_err is not None or mf_path is None:
        return errors + [mf_err or f"{mf_rel}: missing"]
    try:
        mf = json.loads(mf_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return errors + [f"{mf_rel}: invalid JSON ({exc})"]
    if not isinstance(mf, dict):
        return errors + [f"{mf_rel}: root JSON value must be an object"]

    for key, expected_val in (
        ("schema", "caliber-font-manifest/v1"),
        ("geometry", "caliber-v1"),
        ("fontSuiteId", "caliber-duo-v1"),
    ):
        if mf.get(key) != expected_val:
            errors.append(f"{mf_rel}: {key}={mf.get(key)!r} != {expected_val!r}")

    pending_present = "pendingUpstream" in mf
    pending_raw = mf.get("pendingUpstream")
    corrupt_files: set[str] = set()
    missing_ttfs: set[str] = set()
    canonical_woff2_set = frozenset({
        "CaliberDisplay-Bold.woff2",
        "CaliberDisplay-SemiBold.woff2",
        "CaliberText-Medium.woff2",
        "CaliberText-Regular.woff2",
    })
    android_ttf_map = {
        "CaliberDisplay-Bold.ttf": "caliber_display_bold.ttf",
        "CaliberDisplay-SemiBold.ttf": "caliber_display_semibold.ttf",
        "CaliberText-Medium.ttf": "caliber_text_medium.ttf",
        "CaliberText-Regular.ttf": "caliber_text_regular.ttf",
    }
    if pending_present:
        if not isinstance(pending_raw, dict):
            errors.append(f"{mf_rel}: pendingUpstream must be an object")
            pending_raw = {}
        else:
            unk_pending = sorted(set(pending_raw) - {"sourceFolderId", "corruptWoff2", "missingTtfMasters"})
            if unk_pending:
                errors.append(f"{mf_rel}: pendingUpstream has unknown keys {unk_pending}")
            if "sourceFolderId" in pending_raw and (not isinstance(pending_raw["sourceFolderId"], str) or not pending_raw["sourceFolderId"].strip()):
                errors.append(f"{mf_rel}: pendingUpstream.sourceFolderId must be a non-empty string")
            if "corruptWoff2" in pending_raw:
                corrupt_raw = pending_raw["corruptWoff2"]
                if not isinstance(corrupt_raw, list):
                    errors.append(f"{mf_rel}: pendingUpstream.corruptWoff2 must be a list")
                else:
                    for item in corrupt_raw:
                        if not isinstance(item, dict) or not _is_safe_woff2_name(item.get("file")):
                            errors.append(f"{mf_rel}: unsafe or invalid corruptWoff2 entry {item!r}")
                            continue
                        corrupt_files.add(item["file"].casefold())
            if "missingTtfMasters" in pending_raw:
                missing_ttf_raw = pending_raw["missingTtfMasters"]
                if not isinstance(missing_ttf_raw, list):
                    errors.append(f"{mf_rel}: pendingUpstream.missingTtfMasters must be a list")
                else:
                    for item in missing_ttf_raw:
                        if not isinstance(item, str) or item not in android_ttf_map:
                            errors.append(f"{mf_rel}: unsafe or unknown missingTtfMasters entry {item!r}")
                            continue
                        missing_ttfs.add(item)
            if not corrupt_files and not missing_ttfs:
                errors.append(f"{mf_rel}: pendingUpstream must not be empty")
    else:
        pending_raw = {}

    fonts_raw = mf.get("fonts")
    if not isinstance(fonts_raw, list) or not fonts_raw:
        errors.append(f"{mf_rel}: fonts must be a non-empty list")
        fonts_raw = []

    expected_meta: dict[str, tuple[str, int]] = {}
    declared_woff2_cf: set[str] = set()
    for entry in fonts_raw:
        if not isinstance(entry, dict) or not isinstance(entry.get("woff2"), dict):
            errors.append(f"{mf_rel}: invalid font entry")
            continue
        wmeta = entry["woff2"]
        wfile = wmeta.get("file")
        if not _is_safe_woff2_name(wfile):
            errors.append(f"{mf_rel}: unsafe woff2.file {wfile!r}")
            continue
        declared_woff2_cf.add(wfile.casefold())
        wrel = f"assets/fonts/caliber-duo/{wfile}"
        if wfile.casefold() in corrupt_files:
            if (fonts_dir / wfile).exists() or (fonts_dir / wfile).is_symlink():
                errors.append(f"{wrel}: corrupt pendingUpstream WOFF2 must not be committed")
            continue
        fam = entry.get("family")
        wt = entry.get("weight")
        if not isinstance(fam, str) or not fam or type(wt) is not int or wt <= 0:
            errors.append(f"{mf_rel}: invalid family/weight for {wfile}")
            continue
        expected_meta[wfile] = (fam, wt)
        wpath, w_err = _resolve_confined_manifest_path(fonts_dir, wfile, wrel)
        if w_err is not None or wpath is None:
            errors.append(w_err or f"{wrel}: missing verified WOFF2 asset")
            continue
        exp_bytes = wmeta.get("bytes")
        exp_sha = wmeta.get("sha256")
        if type(exp_bytes) is not int or exp_bytes <= 0:
            errors.append(f"{mf_rel}: invalid woff2.bytes for {wfile}")
            continue
        if not isinstance(exp_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", exp_sha):
            errors.append(f"{mf_rel}: invalid woff2.sha256 for {wfile}")
            continue
        try:
            raw = wpath.read_bytes()
        except OSError as exc:
            errors.append(f"{wrel}: unable to read WOFF2 ({exc})")
            continue
        if len(raw) != exp_bytes:
            errors.append(f"{wrel}: byte length {len(raw)} != manifest {exp_bytes}")
        if hashlib.sha256(raw).hexdigest() != exp_sha:
            errors.append(f"{wrel}: sha256 mismatch against caliber-duo-font-manifest.json")
        w2_err = _validate_woff2_bytes(raw)
        if w2_err is not None:
            errors.append(f"{wrel}: {w2_err}")

    for unk_c in sorted(corrupt_files - declared_woff2_cf):
        errors.append(f"{mf_rel}: unknown pendingUpstream.corruptWoff2 entry {unk_c!r}")
    if (declared_woff2_cf | corrupt_files) != {n.casefold() for n in canonical_woff2_set}:
        errors.append(f"{mf_rel}: WOFF2 coverage {sorted(declared_woff2_cf | corrupt_files)} != {sorted(n.casefold() for n in canonical_woff2_set)}")

    allowed_files = {"caliber-duo-font-manifest.json", "caliber-duo.css"} | set(expected_meta)
    for disk_entry in sorted(fonts_dir.rglob("*")):
        rel_sub = disk_entry.relative_to(fonts_dir).as_posix()
        if disk_entry.is_symlink():
            errors.append(f"assets/fonts/caliber-duo/{rel_sub}: symlink forbidden")
        elif disk_entry.is_file() and rel_sub not in allowed_files:
            errors.append(f"assets/fonts/caliber-duo/{rel_sub}: unlisted or pendingUpstream file")

    css_rel = "assets/fonts/caliber-duo/caliber-duo.css"
    css_path, css_err = _resolve_confined_manifest_path(fonts_dir, "caliber-duo.css", css_rel)
    if css_err is not None or css_path is None:
        errors.append(css_err or f"{css_rel}: missing")
    else:
        try:
            css_raw = css_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return errors + [f"{css_rel}: unreadable UTF-8 CSS ({exc})"]
        css_clean, c_err = _strip_css_comments_only(css_raw)
        if c_err is not None or css_clean is None:
            errors.append(f"{css_rel}: malformed CSS ({c_err})")
            return errors
        if "\\" in css_clean:
            errors.append(f"{css_rel}: CSS backslash escape forbidden")
        if _CALIBER_CSS_IMPORT_RE.search(css_clean):
            errors.append(f"{css_rel}: forbidden CSS @import")
        if re.search(r"\bimage-set\s*\(", css_clean, re.I):
            errors.append(f"{css_rel}: forbidden CSS image-set()")
        bad_uri = _has_forbidden_uri(css_clean, reject_protocol_relative=False)
        if bad_uri is not None:
            errors.append(f"{css_rel}: forbidden URI scheme {bad_uri!r}")

        url_re = re.compile(r"url\(\s*(?:\"([^\"]*)\"|'([^']*)'|([^)\s\"']+))\s*\)", re.I)
        for m in url_re.finditer(css_clean):
            uval = m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(3))
            if not uval.startswith("./") or not uval.endswith(".woff2"):
                errors.append(f"{css_rel}: non-local font URL {uval!r}")
                continue
            fname = uval[2:]
            if not _is_safe_woff2_name(fname) or fname.casefold() in corrupt_files or fname not in expected_meta:
                errors.append(f"{css_rel}: disallowed/pending font URL {uval!r}")

        blocks, blk_err = _iter_font_face_blocks(css_clean)
        if blk_err is not None:
            errors.append(f"{css_rel}: malformed CSS ({blk_err})")
            return errors
        seen_rules: set[str] = set()
        for blk in blocks:
            if re.search(r"\blocal\s*\(", blk, re.I):
                errors.append(f"{css_rel}: local() font fallback forbidden in @font-face")
                continue
            urls = [
                m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(3))
                for m in url_re.finditer(blk)
            ]
            if len(urls) != 1:
                errors.append(f"{css_rel}: @font-face must declare exactly 1 url() (found {len(urls)})")
                continue
            uval = urls[0]
            if not uval.startswith("./") or uval[2:] not in expected_meta:
                continue
            fname = uval[2:]
            exp_fam, exp_wt = expected_meta[fname]
            fams = [
                m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(3).strip())
                for m in re.finditer(r"(?:^|;)\s*font-family\s*:\s*(?:\"([^\"]*)\"|'([^']*)'|([^;]+))", blk, re.I)
            ]
            wts = [
                int(m.group(1))
                for m in re.finditer(r"(?:^|;)\s*font-weight\s*:\s*(\d+)\s*(?:;|$)", blk, re.I)
            ]
            if fams != [exp_fam] or wts != [exp_wt]:
                errors.append(
                    f"{css_rel}: @font-face for {fname} has ({fams!r}, {wts!r}) != manifest ({[exp_fam]!r}, {[exp_wt]!r})"
                )
            seen_rules.add(fname)
        for missing_rule in sorted(set(expected_meta) - seen_rules):
            errors.append(f"{css_rel}: missing @font-face rule for {missing_rule}")
        if not _has_root_mono_jetbrains_declaration(css_clean):
            errors.append(f"{css_rel}: --caliber-font-mono must preserve 'JetBrains Mono'")

    android_root = repo_root / "android-app"
    res_font_dir = android_root / "src" / "main" / "res" / "font"
    if android_root.is_symlink() or (android_root / "src").is_symlink() or (android_root / "src" / "main").is_symlink() or (android_root / "src" / "main" / "res").is_symlink() or res_font_dir.is_symlink():
        errors.append("android-app/src/main/res/font: symlink ancestor or directory forbidden")
    elif res_font_dir.exists() and not res_font_dir.is_dir():
        errors.append("android-app/src/main/res/font: expected directory")
    elif res_font_dir.is_dir() or (android_root.is_dir() and missing_ttfs != set(android_ttf_map)):
        if not res_font_dir.is_dir():
            errors.append("android-app/src/main/res/font: missing Android Caliber Duo TTF directory")
        else:
            expected_res_ttfs: set[str] = set()
            seen_tfiles_cf: set[str] = set()
            for entry in fonts_raw:
                if not isinstance(entry, dict):
                    continue
                tmeta = entry.get("ttf")
                if tmeta is None:
                    if not pending_present or not missing_ttfs:
                        errors.append(f"{mf_rel}: missing or invalid ttf object in font entry")
                    continue
                if not isinstance(tmeta, dict):
                    errors.append(f"{mf_rel}: missing or invalid ttf object in font entry")
                    continue
                tfile = tmeta.get("file")
                if not isinstance(tfile, str) or tfile not in android_ttf_map:
                    errors.append(f"{mf_rel}: unexpected ttf.file {tfile!r}")
                    continue
                if tfile.casefold() in seen_tfiles_cf:
                    errors.append(f"{mf_rel}: duplicate ttf.file {tfile!r}")
                    continue
                seen_tfiles_cf.add(tfile.casefold())
                if tfile in missing_ttfs:
                    continue
                res_name = android_ttf_map[tfile]
                expected_res_ttfs.add(res_name)
                rrel = f"android-app/src/main/res/font/{res_name}"
                rpath, r_err = _resolve_confined_manifest_path(res_font_dir, res_name, rrel)
                if r_err is not None or rpath is None:
                    errors.append(r_err or f"{rrel}: missing Android TTF asset")
                    continue
                exp_tbytes = tmeta.get("bytes")
                exp_tsha = tmeta.get("sha256")
                if type(exp_tbytes) is not int or exp_tbytes <= 0 or not isinstance(exp_tsha, str) or not re.fullmatch(r"[0-9a-f]{64}", exp_tsha):
                    errors.append(f"{mf_rel}: invalid ttf metadata for {tfile}")
                    continue
                try:
                    traw = rpath.read_bytes()
                except OSError as exc:
                    errors.append(f"{rrel}: unable to read TTF ({exc})")
                    continue
                if len(traw) != exp_tbytes:
                    errors.append(f"{rrel}: byte length {len(traw)} != manifest {exp_tbytes}")
                if hashlib.sha256(traw).hexdigest() != exp_tsha:
                    errors.append(f"{rrel}: sha256 mismatch against caliber-duo-font-manifest.json")
                if len(traw) < 12 or traw[:4] != b"\x00\x01\x00\x00":
                    errors.append(f"{rrel}: invalid TrueType magic")
            wanted_res_ttfs = set(android_ttf_map.values()) - {android_ttf_map[m] for m in missing_ttfs if m in android_ttf_map}
            if expected_res_ttfs != wanted_res_ttfs:
                errors.append(f"{mf_rel}: Android TTF coverage {sorted(expected_res_ttfs)} != {sorted(wanted_res_ttfs)}")
            for disk_entry in sorted(res_font_dir.rglob("*")):
                rel_sub = disk_entry.relative_to(res_font_dir).as_posix()
                if disk_entry.is_symlink():
                    errors.append(f"android-app/src/main/res/font/{rel_sub}: symlink forbidden")
                elif disk_entry.is_dir():
                    errors.append(f"android-app/src/main/res/font/{rel_sub}: unexpected subdirectory")
                elif disk_entry.is_file() and rel_sub not in expected_res_ttfs:
                    errors.append(f"android-app/src/main/res/font/{rel_sub}: unlisted Android font file")

    return errors


def _load_wave7_seo_sarif_module():
    mod_path = Path(__file__).resolve().parent / "ci" / "ci_governance_seo_sarif.py"
    spec = importlib.util.spec_from_file_location("ci_governance_seo_sarif", mod_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load Wave-7 governance module from {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_WAVE7_MOD = _load_wave7_seo_sarif_module()
GovernanceFinding = _WAVE7_MOD.GovernanceFinding
verify_mirror_html_zero_inline_js = _WAVE7_MOD.verify_mirror_html_zero_inline_js
verify_mirror_server_csp_and_assets = _WAVE7_MOD.verify_mirror_server_csp_and_assets
verify_llms_txt_repo_routes = _WAVE7_MOD.verify_llms_txt_repo_routes
verify_security_doc_tests = _WAVE7_MOD.verify_security_doc_tests
to_sarif = _WAVE7_MOD.to_sarif


def check_wave7_governance_findings(
    repo_root: Path,
    prelisted_files: list[str] | None = None,
) -> list[GovernanceFinding]:
    """Run Wave-7 llms.txt route parity, SECURITY.md/ACTIVE_INVARIANTS.md cited-test proof, and mirror CSP checks."""
    return list(_WAVE7_MOD.run_wave7_governance_checks(repo_root, prelisted_files=prelisted_files))


def check_wave7_governance(
    repo_root: Path,
    prelisted_files: list[str] | None = None,
) -> list[str]:
    return [
        f"{f.file}:{f.line} [{f.rule_id}] {f.message}"
        for f in check_wave7_governance_findings(repo_root, prelisted_files=prelisted_files)
    ]


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Unified mechanical governance, always-loaded context budget, Markdown link/symbol/fact, "
            "retrospective ledger, salted-hash zero-PII hygiene, Wave-7 security/CSP/llms.txt proof, "
            "SARIF 2.1.0 output, and archive purity gate."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (default: parent of scripts/).",
    )
    parser.add_argument("--all", action="store_true", help="Run all repository governance sub-gates.")
    parser.add_argument("--check-agent-parity", action="store_true", help="Verify 10-host parity & contract SHA-256.")
    parser.add_argument("--check-budget", action="store_true", help="Verify always-loaded L0/L1 context budgets.")
    parser.add_argument("--check-links", action="store_true", help="Verify Markdown links, anchors, symbols & facts.")
    parser.add_argument("--check-ledger", action="store_true", help="Verify retrospective ledger & active invariants.")
    parser.add_argument("--check-hygiene", action="store_true", help="Verify Action SHAs & salted-hash zero-PII hygiene.")
    parser.add_argument(
        "--check-brand",
        action="store_true",
        help="Verify Caliber Design System v2.0 (caliber-v1) icons, brand SVGs, Play Store PNG & manifest parity.",
    )
    parser.add_argument(
        "--check-wave7",
        action="store_true",
        help="Verify SECURITY.md/ACTIVE_INVARIANTS.md cited test existence, llms.txt routes & mirror zero-inline-JS CSP.",
    )
    parser.add_argument(
        "--check-archive",
        action="append",
        default=[],
        metavar="ARCHIVE_PATH",
        help="Verify unsealed .apk / .jar / .zip archive purity (may be specified multiple times).",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report to stdout.")
    parser.add_argument(
        "--sarif-out",
        type=Path,
        default=None,
        metavar="SARIF_PATH",
        help="Optional output path to emit SARIF 2.1.0 governance findings JSON.",
    )
    return parser


def _errors_to_findings(gate_name: str, errs: list[str]) -> list[GovernanceFinding]:
    rule_id = "CT-GOV-" + re.sub(r"[^A-Z0-9]+", "_", gate_name.upper()).strip("_")
    out: list[GovernanceFinding] = []
    for err in errs:
        m = re.match(r"^([^:\s]+):(\d+)\s*(?:->\s*)?(.*)$", err)
        if m:
            out.append(GovernanceFinding(rule_id, "error", m.group(1), int(m.group(2)), m.group(3)))
        else:
            out.append(GovernanceFinding(rule_id, "error", "AGENTS.md", 1, err))
    return out


def main(argv: list[str] | None = None) -> int:
    t0 = time.perf_counter()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    run_parity = args.all or args.check_agent_parity
    run_budget = args.all or args.check_budget
    run_links = args.all or args.check_links
    run_ledger = args.all or args.check_ledger
    run_hygiene = args.all or args.check_hygiene
    run_brand = args.all or args.check_brand
    run_wave7 = args.all or args.check_wave7
    archives = [Path(p) for p in args.check_archive]

    if not any((run_parity, run_budget, run_links, run_ledger, run_hygiene, run_brand, run_wave7, bool(archives))):
        parser.error("Specify `--all` or at least one `--check-*` flag.")

    repo_root = args.repo_root.resolve()
    shared_files = list_repo_files(repo_root) if (run_links or run_hygiene or run_wave7) else None
    gate_results: dict[str, list[str]] = {}
    sarif_findings: list[GovernanceFinding] = []

    ledger_future: Future[list[str]] | None = None
    executor: ThreadPoolExecutor | None = None
    try:
        if run_ledger:
            executor = ThreadPoolExecutor(max_workers=1)
            ledger_future = executor.submit(check_ledger, repo_root)

        if run_parity:
            gate_results["agent_parity"] = check_agent_parity(repo_root)
            sarif_findings.extend(_errors_to_findings("agent_parity", gate_results["agent_parity"]))
        if run_budget:
            gate_results["budget"] = check_budget(repo_root)
            sarif_findings.extend(_errors_to_findings("budget", gate_results["budget"]))
        if run_links:
            gate_results["links_symbols_facts"] = check_links(repo_root, prelisted_files=shared_files)
            sarif_findings.extend(_errors_to_findings("links_symbols_facts", gate_results["links_symbols_facts"]))
        if ledger_future is not None:
            gate_results["retro_ledger"] = ledger_future.result()
            sarif_findings.extend(_errors_to_findings("retro_ledger", gate_results["retro_ledger"]))
        if run_hygiene:
            gate_results["hygiene"] = check_hygiene(repo_root, prelisted_files=shared_files)
            sarif_findings.extend(_errors_to_findings("hygiene", gate_results["hygiene"]))
        if run_brand:
            gate_results["brand_caliber"] = check_brand(repo_root, require_present=args.check_brand)
            sarif_findings.extend(_errors_to_findings("brand_caliber", gate_results["brand_caliber"]))
        if run_wave7:
            w7_findings = check_wave7_governance_findings(repo_root, prelisted_files=shared_files)
            sarif_findings.extend(w7_findings)
            gate_results["wave7_sec_csp_llms"] = [
                f"{f.file}:{f.line} [{f.rule_id}] {f.message}" for f in w7_findings
            ]
        for arch in archives:
            resolved_arch = arch if arch.is_absolute() else (Path.cwd() / arch)
            if not resolved_arch.exists():
                resolved_arch = repo_root / arch
            errs = check_archive(resolved_arch)
            gate_results[f"archive:{arch}"] = errs
            sarif_findings.extend(_errors_to_findings("archive", errs))
    finally:
        if executor is not None:
            executor.shutdown(wait=True)

    if args.sarif_out is not None:
        sarif_path = args.sarif_out if args.sarif_out.is_absolute() else (Path.cwd() / args.sarif_out)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(to_sarif(sarif_findings), indent=2) + "\n", encoding="utf-8")

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    all_errors = [err for errs in gate_results.values() for err in errs]
    passed = len(all_errors) == 0

    if args.json:
        print(
            json.dumps(
                {
                    "passed": passed,
                    "elapsed_ms": elapsed_ms,
                    "gates": {k: {"passed": len(v) == 0, "errors": v} for k, v in gate_results.items()},
                },
                indent=2,
            )
        )
    else:
        for gate_name, errs in gate_results.items():
            status = "PASS" if not errs else f"FAIL ({len(errs)})"
            print(f"[ci-governance-gate] {gate_name:<24} : {status}")
            for err in errs:
                print(f"  - {err}", file=sys.stderr)
        summary_word = "PASSED" if passed else "FAILED"
        stream = sys.stdout if passed else sys.stderr
        print(
            f"[ci-governance-gate] {summary_word} ({len(gate_results)} gate(s), {len(all_errors)} error(s), {elapsed_ms:.1f} ms)",
            file=stream,
        )

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
