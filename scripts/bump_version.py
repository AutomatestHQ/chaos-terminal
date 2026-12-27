#!/usr/bin/env python3
"""
bump_version.py — Deterministic Monotonic Release Version Bumper & Tag Verifier for ChaosTerminal.

Guarantees every release receives its own strictly higher semantic `release_version` and
`android_version_code`, updates all version-bearing repository files atomically, re-stamps
`GOVERNANCE-CONTRACT-SHA256` across `AGENTS.md` and all L0 host shims, and provides fail-closed
`--verify-release-tag vX.Y.Z` validation for `.github/workflows/release.yml`.

Python 3.10+ standard library only (zero external pip dependencies).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

SEMVER_CORE_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$", re.ASCII)
CALVER_CORE_RE = re.compile(r"^[1-9]\d*\.\d{8}\.\d+$", re.ASCII)
STAMP_LINE_RE = re.compile(r"^<!--\s*GOVERNANCE-CONTRACT-SHA256:\s*([0-9a-f]{64})\s*-->$")

PROSE_HOST_SHIMS: tuple[str, ...] = (
    "CLAUDE.md",
    "GEMINI.md",
    ".github/copilot-instructions.md",
    ".grok/instructions.md",
    ".cursor/rules/00-governance.mdc",
    ".clinerules",
    ".windsurfrules",
)


def parse_semver_tuple(raw: str) -> tuple[int, int, int]:
    cleaned = raw.strip()
    if cleaned.startswith("v"):
        cleaned = cleaned[1:]
    m = SEMVER_CORE_RE.fullmatch(cleaned)
    if not m:
        raise ValueError(f"Invalid semantic version {raw!r}; expected X.Y.Z (e.g. 4.3.2).")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def compute_agents_contract_sha256(agents_md_text: str) -> str:
    lines: list[str] = []
    normalized_lf = agents_md_text.replace("\r\n", "\n").replace("\r", "\n")
    for raw_line in normalized_lf.split("\n"):
        if raw_line == "" and normalized_lf.endswith("\n") and len(lines) == normalized_lf.count("\n"):
            continue
        stripped = raw_line.rstrip(" \t")
        if STAMP_LINE_RE.match(stripped.strip()):
            continue
        lines.append(stripped)
    normalized = "\n".join(lines).strip("\n") + "\n"
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def discover_git_semver_tags(repo_root: Path) -> list[str]:
    git_dir = repo_root / ".git"
    if not git_dir.exists():
        return []
    try:
        proc = subprocess.run(
            ["git", "tag", "-l", "v*"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("git tag -l v* timed out while checking CalVer tag monotonicity.") from exc
    except OSError:
        return []
    if proc.returncode != 0:
        return []
    tags: list[str] = []
    for line in proc.stdout.splitlines():
        cand = line.strip()
        if cand.startswith("v"):
            ver = cand[1:]
            if CALVER_CORE_RE.fullmatch(ver):
                continue
            if SEMVER_CORE_RE.fullmatch(ver):
                tags.append(ver)
    tags.sort(key=parse_semver_tuple)
    return tags


def discover_git_calver_tags(repo_root: Path) -> list[str]:
    git_dir = repo_root / ".git"
    if not git_dir.exists():
        return []
    try:
        proc = subprocess.run(
            ["git", "tag", "-l", "v*"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("git tag -l v* timed out while checking CalVer tag monotonicity.") from exc
    except OSError:
        return []
    if proc.returncode != 0:
        return []
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import ct_version  # noqa: PLC0415
    tags: list[str] = []
    for line in proc.stdout.splitlines():
        cand = line.strip()
        if cand.startswith("v"):
            ver = cand[1:]
            if CALVER_CORE_RE.fullmatch(ver) and ct_version.is_commit_version(ver):
                tags.append(ver)
    tags.sort(key=ct_version.version_to_android_code)
    return tags


def _is_full_git_checkout(repo_root: Path) -> bool:
    if not (repo_root / ".git").exists():
        return False
    try:
        shallow_proc = subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if shallow_proc.returncode != 0 or shallow_proc.stdout.strip().lower() != "false":
            return False
        head_proc = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return head_proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def validate_release_history(
    history: list[dict[str, object]],
    expected_version: str,
    expected_vc: int,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(history, list) or not history:
        return ["canonical-facts.json `release_history` must be a non-empty list"]

    prev_ver: tuple[int, int, int] | None = None
    prev_vc: int | None = None
    for idx, item in enumerate(history):
        if not isinstance(item, dict):
            errors.append(f"release_history[{idx}] must be an object")
            continue
        ver_raw = item.get("version")
        vc_raw = item.get("android_version_code")
        if not isinstance(ver_raw, str):
            errors.append(f"release_history[{idx}].version must be a string")
            continue
        if not isinstance(vc_raw, int) or isinstance(vc_raw, bool) or vc_raw <= 0:
            errors.append(f"release_history[{idx}].android_version_code must be a positive integer")
            continue
        try:
            ver_tup = parse_semver_tuple(ver_raw)
        except ValueError as exc:
            errors.append(f"release_history[{idx}]: {exc}")
            continue
        if prev_ver is not None and ver_tup <= prev_ver:
            errors.append(
                f"release_history[{idx}] version {ver_raw!r} is not strictly greater than previous {'.'.join(map(str, prev_ver))!r}"
            )
        if prev_vc is not None and vc_raw <= prev_vc:
            errors.append(
                f"release_history[{idx}] android_version_code {vc_raw} is not strictly greater than previous {prev_vc}"
            )
        prev_ver = ver_tup
        prev_vc = vc_raw

    last = history[-1]
    if isinstance(last, dict):
        if last.get("version") != expected_version:
            errors.append(
                f"release_history[-1].version ({last.get('version')!r}) != canonical-facts release_version ({expected_version!r})"
            )
        if last.get("android_version_code") != expected_vc:
            errors.append(
                f"release_history[-1].android_version_code ({last.get('android_version_code')!r}) != canonical-facts android_version_code ({expected_vc!r})"
            )
    return errors


def _replace_once(path: Path, pattern: str, replacement: str, label: str, flags: int = 0) -> None:
    text = path.read_text(encoding="utf-8")
    new_text, count = re.subn(pattern, replacement, text, count=1, flags=flags)
    if count != 1:
        raise RuntimeError(f"Expected 1 match for {label} in {path}, found {count}")
    path.write_text(new_text, encoding="utf-8")


def _replace_all_required(path: Path, pattern: str, replacement: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    new_text, count = re.subn(pattern, replacement, text)
    if count < 1:
        raise RuntimeError(f"Expected >= 1 match for {label} in {path}, found 0")
    path.write_text(new_text, encoding="utf-8")


def restamp_agents_and_shims(repo_root: Path) -> str:
    agents_path = repo_root / "AGENTS.md"
    agents_text = agents_path.read_text(encoding="utf-8")
    new_sha = compute_agents_contract_sha256(agents_text)
    stamp_line = f"<!-- GOVERNANCE-CONTRACT-SHA256: {new_sha} -->"

    updated_agents, cnt = re.subn(
        r"(?m)^<!--\s*GOVERNANCE-CONTRACT-SHA256:\s*[0-9a-f]{64}\s*-->$",
        stamp_line,
        agents_text,
    )
    if cnt != 1:
        raise RuntimeError(f"AGENTS.md missing single GOVERNANCE-CONTRACT-SHA256 stamp line (found {cnt})")
    agents_path.write_text(updated_agents, encoding="utf-8")

    for shim_rel in PROSE_HOST_SHIMS:
        shim_path = repo_root / shim_rel
        if not shim_path.is_file():
            continue
        shim_txt = shim_path.read_text(encoding="utf-8")
        new_shim, s_cnt = re.subn(
            r"(?m)^<!--\s*GOVERNANCE-CONTRACT-SHA256:\s*[0-9a-f]{64}\s*-->$",
            stamp_line,
            shim_txt,
        )
        if s_cnt < 1:
            raise RuntimeError(f"{shim_rel} missing GOVERNANCE-CONTRACT-SHA256 stamp line")
        shim_path.write_text(new_shim, encoding="utf-8")
    return new_sha


def bump_repository_version(
    repo_root: Path,
    *,
    bump_part: str | None = None,
    explicit_version: str | None = None,
    explicit_version_code: int | None = None,
) -> dict[str, object]:
    facts_path = repo_root / "docs" / "governance" / "canonical-facts.json"
    if not facts_path.is_file():
        raise RuntimeError(f"Missing {facts_path}")

    facts = json.loads(facts_path.read_text(encoding="utf-8"))
    cur_ver = str(facts["release_version"]).strip()
    cur_vc = int(facts["android_version_code"])
    cur_tup = parse_semver_tuple(cur_ver)

    history_raw = facts.get("release_history")
    history: list[dict[str, object]] = list(history_raw) if isinstance(history_raw, list) else [
        {"version": cur_ver, "android_version_code": cur_vc}
    ]

    git_tags = discover_git_semver_tags(repo_root)
    max_known_tup = cur_tup
    for entry in history:
        if isinstance(entry, dict) and isinstance(entry.get("version"), str):
            max_known_tup = max(max_known_tup, parse_semver_tuple(str(entry["version"])))
    for gt in git_tags:
        max_known_tup = max(max_known_tup, parse_semver_tuple(gt))

    max_known_vc = max(
        [cur_vc]
        + [
            int(entry["android_version_code"])
            for entry in history
            if isinstance(entry, dict) and isinstance(entry.get("android_version_code"), int)
        ]
    )

    if explicit_version is not None:
        next_ver = explicit_version.strip()
        if next_ver.startswith("v"):
            next_ver = next_ver[1:]
        if CALVER_CORE_RE.fullmatch(next_ver):
            raise ValueError(
                f"CalVer version {explicit_version!r} cannot be written with --set; use ct_version.py for derived CalVer."
            )
        next_tup = parse_semver_tuple(next_ver)
    elif bump_part == "major":
        next_tup = (max_known_tup[0] + 1, 0, 0)
        next_ver = f"{next_tup[0]}.0.0"
    elif bump_part == "minor":
        next_tup = (max_known_tup[0], max_known_tup[1] + 1, 0)
        next_ver = f"{next_tup[0]}.{next_tup[1]}.0"
    elif bump_part == "patch":
        next_tup = (max_known_tup[0], max_known_tup[1], max_known_tup[2] + 1)
        next_ver = f"{next_tup[0]}.{next_tup[1]}.{next_tup[2]}"
    else:
        raise ValueError("Specify either --bump {patch,minor,major} or --set X.Y.Z")

    if next_tup <= max_known_tup:
        max_ver_str = ".".join(map(str, max_known_tup))
        raise ValueError(
            f"New release version {next_ver!r} must be strictly greater than existing release/tag {max_ver_str!r}."
        )

    next_vc = explicit_version_code if explicit_version_code is not None else (max_known_vc + 1)
    if next_vc <= max_known_vc:
        raise ValueError(
            f"New android_version_code {next_vc} must be strictly greater than existing versionCode {max_known_vc}."
        )

    history.append({"version": next_ver, "android_version_code": next_vc})
    hist_errors = validate_release_history(history, next_ver, next_vc)
    if hist_errors:
        raise ValueError("; ".join(hist_errors))

    facts["release_version"] = next_ver
    facts["android_version_code"] = next_vc
    facts["release_history"] = history
    facts_path.write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")

    # 1. AndroidManifest.xml
    manifest_path = repo_root / "android-app" / "src" / "main" / "AndroidManifest.xml"
    _replace_once(
        manifest_path,
        r'android:versionCode="\d+"',
        f'android:versionCode="{next_vc}"',
        "android:versionCode",
    )
    _replace_once(
        manifest_path,
        r'android:versionName="[^"]+"',
        f'android:versionName="{next_ver}"',
        "android:versionName",
    )

    # 2. chaos-server/pom.xml
    _replace_once(
        repo_root / "chaos-server" / "pom.xml",
        r"<Implementation-Version>[^<]+</Implementation-Version>",
        f"<Implementation-Version>{next_ver}</Implementation-Version>",
        "chaos-server/pom.xml <Implementation-Version>",
    )

    # 3. ChaosDaemonMain.java
    _replace_once(
        repo_root / "chaos-server/src/main/java/io/shafthq/chaosterm/server/ChaosDaemonMain.java",
        r'(\bpublic\s+static\s+final\s+String\s+VERSION\s*=\s*")[^"]+("\s*;)',
        rf"\g<1>{next_ver}\2",
        "ChaosDaemonMain.VERSION",
    )

    # 4. DiagnosticRetrospectiveStore.java
    _replace_once(
        repo_root / "android-app/src/main/java/io/shafthq/chaosterm/android/DiagnosticRetrospectiveStore.java",
        r'(\bstatic\s+final\s+String\s+FALLBACK_APP_VERSION_NAME\s*=\s*")[^"]+("\s*;)',
        rf"\g<1>{next_ver}\2",
        "DiagnosticRetrospectiveStore.FALLBACK_APP_VERSION_NAME",
    )

    # 5. AGENTS.md + host shims
    agents_path = repo_root / "AGENTS.md"
    _replace_once(
        agents_path,
        r"(slug\s+`chaos-terminal`,\s+`)v\d+\.\d+\.\d+[^`]*(`)",
        rf"\g<1>v{next_ver}\2",
        "AGENTS.md release_version",
    )
    _replace_once(
        agents_path,
        r"`versionCode=\d+`",
        f"`versionCode={next_vc}`",
        "AGENTS.md versionCode",
    )
    contract_sha = restamp_agents_and_shims(repo_root)

    # 6. ARCHITECTURE.md
    arch_path = repo_root / "ARCHITECTURE.md"
    _replace_once(
        arch_path,
        r"(\brelease\s+`)[^`]+(`)",
        rf"\g<1>{next_ver}\2",
        "ARCHITECTURE.md release_version",
    )
    _replace_once(
        arch_path,
        r"`versionCode=\d+`",
        f"`versionCode={next_vc}`",
        "ARCHITECTURE.md versionCode",
    )

    # 7. skills/chaos-terminal/SKILL.md (optional in minimal fixtures)
    skill_md = repo_root / "skills" / "chaos-terminal" / "SKILL.md"
    if skill_md.is_file():
        _replace_all_required(
            skill_md,
            r"`versionCode=\d+`",
            f"`versionCode={next_vc}`",
            "skills/chaos-terminal/SKILL.md versionCode",
        )

    # 8. .github/ISSUE_TEMPLATE/bug_report.yml (optional in minimal fixtures)
    bug_tpl = repo_root / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml"
    if bug_tpl.is_file():
        _replace_once(
            bug_tpl,
            r'placeholder:\s*"v\d+\.\d+\.\d+[^"]*\(versionCode=\d+\)"',
            f'placeholder: "v{next_ver} (versionCode={next_vc})"',
            "bug_report.yml version placeholder",
        )

    return {
        "previous_version": cur_ver,
        "previous_android_version_code": cur_vc,
        "release_version": next_ver,
        "android_version_code": next_vc,
        "release_tag": f"v{next_ver}",
        "governance_contract_sha256": contract_sha,
    }


def verify_release_tag(
    repo_root: Path,
    release_tag: str,
    *,
    allow_calver: bool = False,
    match_head: bool | None = None,
) -> dict[str, object]:
    tag = release_tag.strip()
    if not tag.startswith("v"):
        raise ValueError(f"Release tag {release_tag!r} must start with 'v' (e.g. v4.3.2 or v4.20261227.0).")
    tag_ver = tag[1:]

    # Accept ChaosEngine commit-derived <MAJOR>.<YYYYMMDD>.<INDEX> tags only when explicitly enabled
    # (prevents SemVer release.yml from publishing a CalVer tag with 4.3.5 artifacts).
    if CALVER_CORE_RE.fullmatch(tag_ver):
        if not allow_calver:
            raise ValueError(
                f"CalVer release tag {tag!r} requires --allow-calver (use release-daily.yml, not SemVer release.yml)."
            )
        scripts_dir = str(Path(__file__).resolve().parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import ct_version  # noqa: PLC0415
        major, _date_str, _idx = ct_version.parse_commit_version(tag_ver)
        vc = ct_version.version_to_android_code(tag_ver)
        if major != ct_version.MAJOR:
            raise ValueError(
                f"CalVer release tag {tag!r} major {major} does not match expected major {ct_version.MAJOR}."
            )
        for gt in discover_git_calver_tags(repo_root):
            if gt == tag_ver:
                continue
            if ct_version.version_to_android_code(gt) >= vc:
                raise ValueError(
                    f"CalVer release tag {tag!r} is not strictly newer than existing CalVer git tag 'v{gt}'."
                )
        full_git = _is_full_git_checkout(repo_root)
        if match_head is True and not full_git:
            raise ValueError("CalVer --match-head requires a full non-shallow git checkout.")
        head_verified = False
        if (match_head is True) or (match_head is None and full_git):
            derived = ct_version.derive_from_git(repo_root)
            if derived["version"] != tag_ver:
                raise ValueError(
                    f"CalVer release tag {tag!r} does not match HEAD-derived version 'v{derived['version']}'."
                )
            head_verified = True
        return {
            "ok": True,
            "release_tag": tag,
            "release_version": tag_ver,
            "android_version_code": vc,
            "version_scheme": "calver_commit_derived",
            "head_verified": head_verified,
        }

    tag_tup = parse_semver_tuple(tag_ver)

    facts_path = repo_root / "docs" / "governance" / "canonical-facts.json"
    facts = json.loads(facts_path.read_text(encoding="utf-8"))
    expected_ver = str(facts["release_version"]).strip()
    expected_vc = int(facts["android_version_code"])

    if tag_ver != expected_ver:
        raise ValueError(
            f"Release tag {tag!r} mismatches canonical-facts.json release_version 'v{expected_ver}'. "
            f"Run 'python3 scripts/bump_version.py --set {tag_ver}' and merge before tagging."
        )

    history = facts.get("release_history")
    if not isinstance(history, list) or not history:
        raise ValueError("canonical-facts.json missing non-empty `release_history` ledger.")
    hist_errors = validate_release_history(history, expected_ver, expected_vc)
    if hist_errors:
        raise ValueError("; ".join(hist_errors))

    manifest_path = repo_root / "android-app" / "src" / "main" / "AndroidManifest.xml"
    m_root = ET.fromstring(manifest_path.read_text(encoding="utf-8"))
    ans = "{http://schemas.android.com/apk/res/android}"
    if m_root.attrib.get(f"{ans}versionName") != expected_ver:
        raise ValueError("AndroidManifest.xml versionName mismatches release tag")
    if m_root.attrib.get(f"{ans}versionCode") != str(expected_vc):
        raise ValueError("AndroidManifest.xml versionCode mismatches canonical-facts.json")

    for gt in discover_git_semver_tags(repo_root):
        if gt == expected_ver:
            continue
        if parse_semver_tuple(gt) >= tag_tup:
            raise ValueError(
                f"Release tag {tag!r} is not strictly newer than existing git tag 'v{gt}'."
            )

    return {
        "ok": True,
        "release_tag": tag,
        "release_version": expected_ver,
        "android_version_code": expected_vc,
        "release_history_len": len(history),
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Deterministic monotonic version bumper and release-tag uniqueness gate for ChaosTerminal."
    )
    p.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root directory (default: parent of scripts/).",
    )
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--bump",
        choices=("patch", "minor", "major"),
        help="Increment release_version (patch/minor/major) and android_version_code (+1).",
    )
    mode.add_argument(
        "--set",
        dest="explicit_version",
        help="Set explicit semantic version X.Y.Z (must be strictly greater than current & all prior tags).",
    )
    mode.add_argument(
        "--verify-release-tag",
        dest="verify_tag",
        help="Fail-closed verification that vX.Y.Z or v<MAJOR>.<YYYYMMDD>.<INDEX> matches repo invariants.",
    )
    mode.add_argument(
        "--derive-from-git",
        action="store_true",
        help="Derive ChaosEngine <MAJOR>.<YYYYMMDD>.<INDEX> version and bijective versionCode from git history.",
    )
    mode.add_argument(
        "--write-release-meta",
        type=Path,
        dest="write_release_meta",
        help="Write derived RELEASE_META.json to the given path without dirtying tracked files.",
    )
    p.add_argument(
        "--allow-calver",
        action="store_true",
        help="Allow ChaosEngine <MAJOR>.<YYYYMMDD>.<INDEX> tags with --verify-release-tag (for release-daily.yml).",
    )
    p.add_argument(
        "--match-head",
        action="store_true",
        default=None,
        help="Require CalVer --verify-release-tag to match HEAD-derived version in a full non-shallow git checkout.",
    )
    p.add_argument(
        "--version-code",
        type=int,
        dest="version_code",
        help="Optional explicit android_version_code for --set / --bump (must exceed current android_version_code).",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo_root = args.repo_root.expanduser().resolve()
    try:
        if args.derive_from_git or args.write_release_meta:
            scripts_dir = str(Path(__file__).resolve().parent)
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            import ct_version  # noqa: PLC0415
            if args.write_release_meta:
                res = ct_version.write_release_meta(repo_root, args.write_release_meta)
            else:
                res = ct_version.derive_from_git(repo_root)
        elif args.verify_tag:
            res = verify_release_tag(
                repo_root,
                args.verify_tag,
                allow_calver=args.allow_calver,
                match_head=args.match_head,
            )
        else:
            res = bump_repository_version(
                repo_root,
                bump_part=args.bump,
                explicit_version=args.explicit_version,
                explicit_version_code=args.version_code,
            )
    except (OSError, ValueError, RuntimeError, ET.ParseError, json.JSONDecodeError) as exc:
        print(f"[bump-version] ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
