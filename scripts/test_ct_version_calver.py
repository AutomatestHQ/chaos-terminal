#!/usr/bin/env python3
"""Unit tests for ChaosTerminal commit-derived CalVer versioning."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import bump_version  # noqa: E402
import ct_version  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True)


class TestCtVersionCalver(unittest.TestCase):
    def test_bijective_android_version_code(self) -> None:
        cases = [
            ("4.20261227.0", 400_360_000),
            ("4.20261227.42", 400_360_042),
            ("4.20260101.0", 400_000_000),
            ("4.20270101.999", 400_365_999),
        ]
        for ver, expected_code in cases:
            code = ct_version.version_to_android_code(ver)
            self.assertEqual(code, expected_code)
            self.assertGreater(code, ct_version.FALLBACK_VERSION_CODE)
            self.assertLessEqual(code, ct_version.MAX_ANDROID_VERSION_CODE)
            self.assertEqual(ct_version.android_code_to_version(code), ver)

    def test_rejects_invalid_and_out_of_range(self) -> None:
        for bad in ("0.20261227.0", "4.20261399.0", "4.20261227.1000", "4.3.5", "bad"):
            with self.assertRaises(ValueError):
                ct_version.version_to_android_code(bad)
        self.assertTrue(ct_version.is_supported_release_version("4.3.5"))
        self.assertTrue(ct_version.is_supported_release_version("v4.20261227.0"))

    def test_derive_from_isolated_git_history_and_meta_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git(repo, "init")
            _git(repo, "config", "user.email", "calver@example.com")
            _git(repo, "config", "user.name", "CalVer Test")
            (repo / "README").write_text("one\n", encoding="utf-8")
            _git(repo, "add", "README")
            env = {"GIT_AUTHOR_DATE": "2026-12-27T10:00:00Z", "GIT_COMMITTER_DATE": "2026-12-27T10:00:00Z"}
            subprocess.run(
                ["git", "commit", "-m", "first"],
                cwd=str(repo),
                check=True,
                capture_output=True,
                text=True,
                env={**dict(**{k: v for k, v in __import__("os").environ.items()}), **env},
            )
            (repo / "README").write_text("two\n", encoding="utf-8")
            _git(repo, "add", "README")
            env2 = {"GIT_AUTHOR_DATE": "2026-12-27T11:00:00Z", "GIT_COMMITTER_DATE": "2026-12-27T11:00:00Z"}
            subprocess.run(
                ["git", "commit", "-m", "second"],
                cwd=str(repo),
                check=True,
                capture_output=True,
                text=True,
                env={**dict(**{k: v for k, v in __import__("os").environ.items()}), **env2},
            )
            now_future = datetime(2027, 1, 1, tzinfo=timezone.utc)
            meta = ct_version.derive_from_git(repo, now_utc=now_future)
            self.assertEqual(meta["version"], "4.20261227.1")
            self.assertEqual(meta["android_version_code"], 400_360_001)
            out = Path(td) / "RELEASE_META.json"
            ct_version.write_release_meta(repo, out, now_utc=now_future)
            verified = ct_version.verify_release_meta(out)
            self.assertEqual(verified["version"], meta["version"])
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["commit_sha"], meta["commit_sha"])

    def test_check_real_repo_when_history_is_complete(self) -> None:
        shallow = subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if shallow.stdout.strip() == "true":
            self.skipTest("shallow clone cannot derive commit CalVer")
        meta = ct_version.check_derived(REPO_ROOT)
        self.assertTrue(ct_version.is_commit_version(meta["version"]))
        self.assertGreater(meta["android_version_code"], ct_version.FALLBACK_VERSION_CODE)

    def test_bump_version_accepts_calver_tag(self) -> None:
        res = bump_version.verify_release_tag(REPO_ROOT, "v4.20261227.0")
        self.assertTrue(res["ok"])
        self.assertEqual(res["android_version_code"], 400_360_000)


if __name__ == "__main__":
    unittest.main()
