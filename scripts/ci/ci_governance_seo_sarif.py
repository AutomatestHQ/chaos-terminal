#!/usr/bin/env python3
"""Clean-room llms.txt route parity, DesktopConsoleMirrorServer zero-inline-JS CSP verifier,
SECURITY.md cited-test-existence proof & SARIF 2.1.0 emitter for AutomatestHQ/chaos-terminal (RDW7-CT-E1).
"""
from __future__ import annotations

from dataclasses import dataclass
import html.parser
import pathlib
import re
import urllib.parse

INLINE_EVENT_RE = re.compile(r"^on[a-z]+$", re.IGNORECASE)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)\s]+)\)")
CITED_TEST_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]*Test(?:#[A-Za-z0-9_]+)?|test_[A-Za-z0-9_]+)\b")
JAVA_METHOD_RE = re.compile(r"\b(?:public|protected|private)?\s*(?:static\s+)?void\s+([A-Za-z0-9_]+)\s*\(")


@dataclass(slots=True)
class GovernanceFinding:
    rule_id: str
    severity: str  # error | warning
    file: str
    line: int
    message: str


class _ZeroInlineJsInspector(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.violations: list[tuple[int, str]] = []
        self._in_external_script = False
        self._script_start_line = 1

    def _inspect_tag_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        line = self.getpos()[0]
        lower_tag = tag.lower()
        first_src_seen = False
        first_src_val = ""
        for raw_k, raw_v in attrs:
            k = raw_k.lower()
            v = raw_v or ""
            if lower_tag == "script" and k == "src" and not first_src_seen:
                first_src_seen = True
                first_src_val = v.strip()
            if INLINE_EVENT_RE.match(k):
                self.violations.append((line, f"Inline event attribute '{k}' violates zero-inline-JS mirror CSP."))
            if k == "srcdoc":
                self.violations.append((line, "srcdoc attribute violates zero-inline-JS mirror CSP."))
            if k in {"href", "src", "action", "formaction", "xlink:href", "data"}:
                compact = re.sub(r"[\x00-\x20\x7f]+", "", v).lower()
                if compact.startswith(("javascript:", "data:", "vbscript:")):
                    self.violations.append((line, f"Disallowed URI scheme in '{k}' violates zero-inline-JS mirror CSP."))
        if lower_tag == "script":
            if not first_src_seen or not first_src_val:
                self.violations.append((line, "Inline <script> without external src violates script-src 'self' CSP."))
                self._in_external_script = False
            else:
                self._in_external_script = True
                self._script_start_line = line

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._inspect_tag_attrs(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # HTML5 <script> is not a void element; keep external-script body tracking active until </script>.
        self._inspect_tag_attrs(tag, attrs)

    def handle_data(self, data: str) -> None:
        if self._in_external_script and data.strip():
            self.violations.append(
                (self._script_start_line, "Non-empty inline body inside <script src=...> violates script-src 'self' CSP.")
            )
            self._in_external_script = False

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self._in_external_script = False


def _extract_java_string_const(source: str, const_name: str) -> tuple[int, str] | None:
    """Linear-time quote-aware extractor for a Java string constant (zero regex backtracking)."""
    idx = source.find(const_name)
    if idx < 0:
        return None
    eq_idx = source.find("=", idx + len(const_name))
    if eq_idx < 0:
        return None
    n = len(source)
    p = eq_idx + 1
    parts: list[str] = []
    while p < n:
        ch = source[p]
        if ch == ";":
            ln = source.count("\n", 0, idx) + 1
            return ln, "".join(parts)
        if ch == '"':
            p += 1
            buf: list[str] = []
            while p < n and source[p] != '"':
                if source[p] == "\\" and p + 1 < n:
                    buf.append(source[p + 1])
                    p += 2
                else:
                    buf.append(source[p])
                    p += 1
            parts.append("".join(buf))
            if p < n and source[p] == '"':
                p += 1
            continue
        p += 1
    return None


def verify_mirror_html_zero_inline_js(html_text: str, rel_file: str) -> list[GovernanceFinding]:
    insp = _ZeroInlineJsInspector()
    insp.feed(html_text)
    insp.close()
    return [GovernanceFinding("CT-CSP-001", "error", rel_file, ln, msg) for ln, msg in insp.violations]


def verify_mirror_server_csp_and_assets(
    repo_root: pathlib.Path,
    prelisted_files: list[str] | None = None,
) -> list[GovernanceFinding]:
    findings: list[GovernanceFinding] = []
    server_src = (
        repo_root
        / "chaos-server"
        / "src"
        / "main"
        / "java"
        / "io"
        / "shafthq"
        / "chaosterm"
        / "server"
        / "DesktopConsoleMirrorServer.java"
    )
    if server_src.is_file():
        rel_src = server_src.relative_to(repo_root).as_posix()
        txt = server_src.read_text(encoding="utf-8", errors="replace")
        extracted = _extract_java_string_const(txt, "STRICT_MIRROR_CSP")
        if extracted is None:
            findings.append(
                GovernanceFinding(
                    "CT-CSP-002",
                    "error",
                    rel_src,
                    1,
                    "DesktopConsoleMirrorServer must declare STRICT_MIRROR_CSP with script-src 'self'.",
                )
            )
        else:
            ln, csp_val = extracted
            if "script-src 'self'" not in csp_val or "unsafe-inline" in csp_val or "unsafe-eval" in csp_val:
                findings.append(
                    GovernanceFinding(
                        "CT-CSP-002",
                        "error",
                        rel_src,
                        ln,
                        "DesktopConsoleMirrorServer STRICT_MIRROR_CSP must enforce script-src 'self' without unsafe-inline/unsafe-eval.",
                    )
                )

    if prelisted_files is not None:
        html_paths = [
            repo_root / rel
            for rel in prelisted_files
            if rel.startswith("chaos-server/")
            and "/target/" not in f"/{rel}"
            and rel.lower().endswith((".html", ".htm"))
        ]
    else:
        server_dir = repo_root / "chaos-server"
        html_paths = []
        if server_dir.is_dir():
            for ext in ("*.html", "*.htm"):
                for html_path in sorted(server_dir.rglob(ext)):
                    if "target" not in html_path.parts:
                        html_paths.append(html_path)

    for html_path in html_paths:
        if not html_path.is_file():
            continue
        rel_html = html_path.relative_to(repo_root).as_posix()
        findings.extend(
            verify_mirror_html_zero_inline_js(
                html_path.read_text(encoding="utf-8", errors="replace"),
                rel_html,
            )
        )
    return findings


def verify_llms_txt_repo_routes(llms_path: pathlib.Path, repo_root: pathlib.Path) -> list[GovernanceFinding]:
    findings: list[GovernanceFinding] = []
    if not llms_path.is_file():
        return [GovernanceFinding("CT-LLMS-001", "error", "llms.txt", 1, "llms.txt missing from repository root.")]
    root_resolved = repo_root.resolve()
    for lineno, line in enumerate(llms_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        for raw_target in MD_LINK_RE.findall(line):
            parsed = urllib.parse.urlparse(raw_target)
            if parsed.scheme in {"http", "https", "mailto"}:
                continue
            rel = parsed.path.lstrip("/")
            if not rel:
                continue
            candidate = (root_resolved / rel).resolve()
            try:
                candidate.relative_to(root_resolved)
            except ValueError:
                findings.append(
                    GovernanceFinding(
                        "CT-LLMS-002",
                        "error",
                        "llms.txt",
                        lineno,
                        f"Relative route listed in llms.txt escapes repository root: {rel}",
                    )
                )
                continue
            if not candidate.exists():
                findings.append(
                    GovernanceFinding(
                        "CT-LLMS-002",
                        "error",
                        "llms.txt",
                        lineno,
                        f"Relative route listed in llms.txt does not exist in git worktree: {rel}",
                    )
                )
    return findings


def _discover_test_symbols(
    repo_root: pathlib.Path,
    prelisted_files: list[str] | None = None,
) -> tuple[set[str], set[str], set[str]]:
    discovered_classes: set[str] = set()
    discovered_methods: set[str] = set()
    discovered_py: set[str] = set()

    if prelisted_files is not None:
        java_tests = [
            repo_root / rel
            for rel in prelisted_files
            if rel.endswith("Test.java") and not rel.startswith(("target/", "build/"))
        ]
        kt_tests = [
            repo_root / rel
            for rel in prelisted_files
            if rel.endswith("Test.kt") and not rel.startswith(("target/", "build/"))
        ]
        py_tests = [
            repo_root / rel
            for rel in prelisted_files
            if pathlib.PurePosixPath(rel).name.startswith("test_") and rel.endswith(".py")
        ]
    else:
        java_tests = [p for p in repo_root.rglob("*Test.java") if "target" not in p.parts and "build" not in p.parts]
        kt_tests = [p for p in repo_root.rglob("*Test.kt") if "target" not in p.parts and "build" not in p.parts]
        py_tests = [p for p in repo_root.rglob("test_*.py") if "target" not in p.parts and "build" not in p.parts]

    for java_test in java_tests:
        if not java_test.is_file():
            continue
        cls = java_test.stem
        discovered_classes.add(cls)
        txt = java_test.read_text(encoding="utf-8", errors="replace")
        for m_name in JAVA_METHOD_RE.findall(txt):
            discovered_methods.add(f"{cls}#{m_name}")
    for kt_test in kt_tests:
        if kt_test.is_file():
            discovered_classes.add(kt_test.stem)
    for py_test in py_tests:
        if not py_test.is_file():
            continue
        discovered_py.add(py_test.stem)
        txt = py_test.read_text(encoding="utf-8", errors="replace")
        discovered_py.update(re.findall(r"\bdef\s+(test_[A-Za-z0-9_]+)\s*\(", txt))
    return discovered_classes, discovered_methods, discovered_py


def _check_doc_cited_tests(
    doc_path: pathlib.Path,
    repo_root: pathlib.Path,
    discovered: tuple[set[str], set[str], set[str]],
) -> list[GovernanceFinding]:
    if not doc_path.is_file():
        return []
    discovered_classes, discovered_methods, discovered_py = discovered
    findings: list[GovernanceFinding] = []
    rel_doc = doc_path.relative_to(repo_root).as_posix()
    for lineno, line in enumerate(doc_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        for token in CITED_TEST_RE.findall(line):
            if "#" in token:
                found = token in discovered_methods
            elif token.startswith("test_"):
                found = token in discovered_py
            else:
                found = token in discovered_classes
            if not found:
                findings.append(
                    GovernanceFinding(
                        "CT-SEC-001",
                        "error",
                        rel_doc,
                        lineno,
                        f"Cited security invariant test '{token}' not found in Java/Kotlin/Python test discovery.",
                    )
                )
    return findings


def verify_security_doc_tests(
    doc_path: pathlib.Path,
    repo_root: pathlib.Path,
    prelisted_files: list[str] | None = None,
) -> list[GovernanceFinding]:
    if not doc_path.is_file():
        return []
    discovered = _discover_test_symbols(repo_root, prelisted_files=prelisted_files)
    return _check_doc_cited_tests(doc_path, repo_root, discovered)


def run_wave7_governance_checks(
    repo_root: pathlib.Path,
    prelisted_files: list[str] | None = None,
) -> list[GovernanceFinding]:
    findings: list[GovernanceFinding] = []
    findings.extend(verify_llms_txt_repo_routes(repo_root / "llms.txt", repo_root))
    sec_docs = [
        repo_root / "SECURITY.md",
        repo_root / "docs" / "retrospectives" / "ACTIVE_INVARIANTS.md",
    ]
    if any(p.is_file() for p in sec_docs):
        discovered = _discover_test_symbols(repo_root, prelisted_files=prelisted_files)
        for doc_path in sec_docs:
            findings.extend(_check_doc_cited_tests(doc_path, repo_root, discovered))
    findings.extend(verify_mirror_server_csp_and_assets(repo_root, prelisted_files=prelisted_files))
    return findings


def to_sarif(findings: list[GovernanceFinding]) -> dict:
    rules: dict[str, GovernanceFinding] = {}
    for f in findings:
        rules.setdefault(f.rule_id, f)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "chaos-terminal-governance-gate",
                        "version": "1.0.0",
                        "rules": [
                            {"id": rid, "shortDescription": {"text": sample.message}}
                            for rid, sample in sorted(rules.items())
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": f.severity,
                        "message": {"text": f.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file.replace("\\", "/")},
                                    "region": {"startLine": max(1, f.line)},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }
