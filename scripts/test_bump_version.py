#!/usr/bin/env python3
"""Unit tests for scripts/bump_version.py monotonic release versioning & tag verification."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bump_version  # noqa: E402
import ci_governance_gate  # noqa: E402


def _seed_synthetic_repo(root: Path, version: str = "4.3.1", vc: int = 27) -> None:
    (root / "docs" / "governance").mkdir(parents=True, exist_ok=True)
    (root / "android-app" / "src" / "main" / "java" / "io" / "shafthq" / "chaosterm" / "android").mkdir(
        parents=True, exist_ok=True
    )
    (root / "chaos-server" / "src" / "main" / "java" / "io" / "shafthq" / "chaosterm" / "server").mkdir(
        parents=True, exist_ok=True
    )
    (root / "skills" / "chaos-terminal").mkdir(parents=True, exist_ok=True)
    (root / ".github" / "ISSUE_TEMPLATE").mkdir(parents=True, exist_ok=True)
    (root / ".cursor" / "rules").mkdir(parents=True, exist_ok=True)

    facts = {
        "schema_version": "1.0",
        "release_version": version,
        "android_package": "io.shafthq.chaosterm.android",
        "android_version_code": vc,
        "release_history": [
            {"version": "4.3.0", "android_version_code": vc - 1},
            {"version": version, "android_version_code": vc},
        ],
    }
    (root / "docs" / "governance" / "canonical-facts.json").write_text(
        json.dumps(facts, indent=2) + "\n", encoding="utf-8"
    )
    (root / "android-app" / "src" / "main" / "AndroidManifest.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
        '    package="io.shafthq.chaosterm.android"\n'
        f'    android:versionCode="{vc}"\n'
        f'    android:versionName="{version}">\n'
        '    <uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35" />\n'
        "</manifest>\n",
        encoding="utf-8",
    )
    (root / "chaos-server" / "pom.xml").write_text(
        "<project>\n"
        "  <build><plugins><plugin><configuration><transformers><transformer>\n"
        f"    <manifestEntries><Implementation-Version>{version}</Implementation-Version></manifestEntries>\n"
        "  </transformer></transformers></configuration></plugin></plugins></build>\n"
        "</project>\n",
        encoding="utf-8",
    )
    (root / "chaos-server/src/main/java/io/shafthq/chaosterm/server/ChaosDaemonMain.java").write_text(
        "package io.shafthq.chaosterm.server;\n"
        "public final class ChaosDaemonMain {\n"
        f'    public static final String VERSION = "{version}";\n'
        "}\n",
        encoding="utf-8",
    )
    (
        root / "android-app/src/main/java/io/shafthq/chaosterm/android/DiagnosticRetrospectiveStore.java"
    ).write_text(
        "package io.shafthq.chaosterm.android;\n"
        "final class DiagnosticRetrospectiveStore {\n"
        f'    static final String FALLBACK_APP_VERSION_NAME = "{version}";\n'
        "}\n",
        encoding="utf-8",
    )
    agents_body = (
        "# ChaosTerminal — Canonical Agent Contract\n"
        "<!-- GOVERNANCE-CONTRACT-SHA256: 0000000000000000000000000000000000000000000000000000000000000000 -->\n\n"
        "## Identity & Naming Bridge\n\n"
        f"- **Product:** **ChaosTerminal** (*by Automatest*, slug `chaos-terminal`, `v{version}`).\n"
        f'- **Android Module:** `android-app` (`package="io.shafthq.chaosterm.android"`, `versionCode={vc}`).\n'
    )
    (root / "AGENTS.md").write_text(agents_body, encoding="utf-8")
    for shim in bump_version.PROSE_HOST_SHIMS:
        sp = root / shim
        sp.parent.mkdir(parents=True, exist_ok=True)
        prefix = "---\nalwaysApply: true\n---\n" if shim.endswith(".mdc") else ""
        sp.write_text(
            prefix
            + "<!-- GOVERNANCE-CONTRACT-SHA256: 0000000000000000000000000000000000000000000000000000000000000000 -->\n"
            + "See AGENTS.md.\n",
            encoding="utf-8",
        )
    bump_version.restamp_agents_and_shims(root)

    (root / "ARCHITECTURE.md").write_text(
        f"**ChaosTerminal** (release `{version}`) architecture.\n\n"
        "## 1. Identity & Backward-Compatibility Naming Bridge\n\n"
        f"- Android Application ID: `io.shafthq.chaosterm.android` (`versionCode={vc}`)\n",
        encoding="utf-8",
    )
    (root / "skills" / "chaos-terminal" / "SKILL.md").write_text(
        f"# ChaosTerminal\nCompanion (`versionCode={vc}`).\nTracked manifest keeps `versionCode={vc}`.\n",
        encoding="utf-8",
    )
    (root / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml").write_text(
        f'      placeholder: "v{version} (versionCode={vc})"\n',
        encoding="utf-8",
    )


class BumpVersionTests(unittest.TestCase):
    def test_patch_minor_major_bumps_increment_monotonically_and_restamp_contract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _seed_synthetic_repo(root, "4.3.1", 27)

            res1 = bump_version.bump_repository_version(root, bump_part="patch")
            self.assertEqual(res1["release_version"], "4.3.2")
            self.assertEqual(res1["android_version_code"], 28)

            # Verify contract SHA matches ci_governance_gate's own hash calculator
            expected_sha = ci_governance_gate.compute_agents_contract_sha256(
                (root / "AGENTS.md").read_text(encoding="utf-8")
            )
            self.assertEqual(res1["governance_contract_sha256"], expected_sha)

            v_ok = bump_version.verify_release_tag(root, "v4.3.2")
            self.assertTrue(v_ok["ok"])
            self.assertEqual(v_ok["release_history_len"], 3)

            # Old tag must fail closed
            with self.assertRaises(ValueError):
                bump_version.verify_release_tag(root, "v4.3.1")

            # Reusing or downgrading version or versionCode must fail closed
            with self.assertRaises(ValueError):
                bump_version.bump_repository_version(root, explicit_version="4.3.2")
            with self.assertRaises(ValueError):
                bump_version.bump_repository_version(root, explicit_version="4.3.1")
            with self.assertRaises(ValueError):
                bump_version.bump_repository_version(root, explicit_version="4.3.3", explicit_version_code=28)

            # Minor bump advances to 4.4.0 and versionCode=29
            res2 = bump_version.bump_repository_version(root, bump_part="minor")
            self.assertEqual(res2["release_version"], "4.4.0")
            self.assertEqual(res2["android_version_code"], 29)
            self.assertIn('placeholder: "v4.4.0 (versionCode=29)"', (root / ".github/ISSUE_TEMPLATE/bug_report.yml").read_text(encoding="utf-8"))
            self.assertIn("`versionCode=29`", (root / "skills/chaos-terminal/SKILL.md").read_text(encoding="utf-8"))

    def test_calver_major_and_monotonicity_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            import subprocess
            subprocess.run(["git", "init"], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(root), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(root), check=True)
            (root / "f.txt").write_text("x\n", encoding="utf-8")
            subprocess.run(["git", "add", "f.txt"], cwd=str(root), check=True)
            subprocess.run(
                ["git", "commit", "-m", "c1"],
                cwd=str(root),
                check=True,
                capture_output=True,
                env={
                    **__import__("os").environ,
                    "GIT_AUTHOR_DATE": "2026-01-10T08:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-01-10T08:00:00Z",
                },
            )
            subprocess.run(["git", "tag", "v4.20260110.0"], cwd=str(root), check=True)
            self.assertEqual(bump_version.discover_git_calver_tags(root), ["4.20260110.0"])
            ok = bump_version.verify_release_tag(root, "v4.20260110.0", allow_calver=True)
            self.assertTrue(ok["ok"])
            self.assertTrue(ok["head_verified"])
            with self.assertRaises(ValueError):
                bump_version.verify_release_tag(root, "v5.20260110.0", allow_calver=True)
            subprocess.run(["git", "tag", "v4.20260111.0"], cwd=str(root), check=True)
            with self.assertRaises(ValueError):
                bump_version.verify_release_tag(root, "v4.20260110.0", allow_calver=True)


if __name__ == "__main__":
    unittest.main()
