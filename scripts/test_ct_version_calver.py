#!/usr/bin/env python3
"""Unit tests for ChaosTerminal commit-derived CalVer versioning."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import bump_version  # noqa: E402
import ct_version  # noqa: E402


def _git(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> None:
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    subprocess.run(
        ["git", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )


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
        for bad in (
            "0.20261227.0",
            "4.20261399.0",
            "4.20261227.1000",
            "4.20261227.01",
            "vv4.20261227.0",
            "4.20251231.0",
            "4.23000101.0",
            "4.3.5",
            "bad",
        ):
            with self.assertRaises(ValueError, msg=f"expected ValueError for {bad!r}"):
                ct_version.version_to_android_code(bad)
        for bad_code in (0, -1, True, False, 99_999_999, ct_version.MAX_ANDROID_VERSION_CODE + 1):
            with self.assertRaises(ValueError):
                ct_version.android_code_to_version(bad_code)  # type: ignore[arg-type]
        self.assertTrue(ct_version.is_supported_release_version("4.3.5"))
        self.assertTrue(ct_version.is_supported_release_version("v4.20261227.0"))
        self.assertFalse(ct_version.is_supported_release_version("4.20261399.0"))
        self.assertFalse(ct_version.is_supported_release_version("vv4.20261227.0"))
        self.assertFalse(ct_version.is_supported_release_version("4.20261227.01"))
        self.assertFalse(ct_version.is_supported_release_version("4.20251231.0"))
        self.assertFalse(ct_version.is_supported_release_version("4.23000101.0"))
        self.assertFalse(ct_version.is_supported_release_version("22.20261227.0"))
        self.assertFalse(ct_version.is_commit_version("4.20251231.0"))
        self.assertFalse(ct_version.is_commit_version("22.20261227.0"))
        self.assertFalse(ct_version.is_supported_release_version("\u0664.\u0663.\u0665"))
        self.assertFalse(ct_version.is_supported_release_version("\u0664.\u0662\u0660\u0662\u0666\u0661\u0662\u0662\u0667.\u0660"))

    def test_derive_from_isolated_git_history_and_meta_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git(repo, "init")
            _git(repo, "config", "user.email", "calver@example.com")
            _git(repo, "config", "user.name", "CalVer Test")
            (repo / "README").write_text("one\n", encoding="utf-8")
            _git(repo, "add", "README")
            _git(
                repo,
                "commit",
                "-m",
                "first",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-12-27T10:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-12-27T10:00:00Z",
                },
            )
            (repo / "README").write_text("two\n", encoding="utf-8")
            _git(repo, "add", "README")
            _git(
                repo,
                "commit",
                "-m",
                "second",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-12-27T11:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-12-27T11:00:00Z",
                },
            )
            now_future = datetime(2027, 1, 1, tzinfo=timezone.utc)
            meta = ct_version.derive_from_git(repo, now_utc=now_future)
            self.assertEqual(meta["version"], "4.20261227.1")
            self.assertEqual(meta["release_tag"], "v4.20261227.1")
            self.assertEqual(meta["android_version_code"], 400_360_001)

            with self.assertRaises(RuntimeError):
                ct_version.derive_from_git(repo, now_utc=datetime(2026, 12, 27, 10, 30, tzinfo=timezone.utc))

            out = Path(td) / "RELEASE_META.json"
            ct_version.write_release_meta(repo, out, now_utc=now_future)
            verified = ct_version.verify_release_meta(out)
            self.assertEqual(verified["version"], meta["version"])
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["commit_sha"], meta["commit_sha"])

            tampered = Path(td) / "TAMPERED_META.json"
            tampered.write_text(
                json.dumps({"version": "4.20261227.1", "android_version_code": 400_360_999}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                ct_version.verify_release_meta(tampered)

            dup_keys = Path(td) / "DUP_KEYS_META.json"
            dup_keys.write_text(
                '{"version":"4.20261227.1","version":"4.20261227.2","android_version_code":400360002}\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                ct_version.verify_release_meta(dup_keys)

            v_prefixed = Path(td) / "V_PREFIX_META.json"
            v_prefixed.write_text(
                json.dumps({"version": "v4.20261227.1", "android_version_code": 400_360_001}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                ct_version.verify_release_meta(v_prefixed)

            if hasattr(os, "symlink"):
                sym = Path(td) / "symlink-meta.json"
                try:
                    os.symlink(out, sym)
                except OSError:
                    sym = None
                if sym is not None:
                    with self.assertRaises(ValueError):
                        ct_version.verify_release_meta(sym)
                    with self.assertRaises(ValueError):
                        ct_version.write_release_meta(repo, sym, now_utc=now_future)

            if hasattr(os, "mkfifo"):
                fifo = Path(td) / "meta.fifo"
                os.mkfifo(fifo)
                with self.assertRaises(ValueError):
                    ct_version.verify_release_meta(fifo)
                with self.assertRaises(ValueError):
                    ct_version.write_release_meta(repo, fifo, now_utc=now_future)

            _git(repo, "tag", "v4.3.5")
            _git(repo, "tag", "v4.20261227.0")
            self.assertEqual(bump_version.discover_git_semver_tags(repo), ["4.3.5"])

    def test_real_repo_history_when_complete(self) -> None:
        shallow = subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if shallow.returncode != 0 or shallow.stdout.strip().lower() == "true":
            self.skipTest("shallow or non-git checkout cannot derive commit CalVer")
        now_future = datetime(2030, 1, 1, tzinfo=timezone.utc)
        meta = ct_version.derive_from_git(REPO_ROOT, now_utc=now_future)
        self.assertTrue(ct_version.is_commit_version(meta["version"]))
        self.assertEqual(meta["release_tag"], f"v{meta['version']}")
        self.assertGreater(meta["android_version_code"], 400_000_000)

    def test_bump_version_accepts_calver_tag_and_rejects_bad_calver(self) -> None:
        with tempfile.TemporaryDirectory() as isolated:
            with self.assertRaises(ValueError):
                bump_version.verify_release_tag(Path(isolated), "v4.20261227.0")
            res = bump_version.verify_release_tag(Path(isolated), "v4.20261227.0", allow_calver=True)
        self.assertTrue(res["ok"])
        self.assertEqual(res["android_version_code"], 400_360_000)
        self.assertEqual(res["version_scheme"], "calver_commit_derived")
        with self.assertRaises(ValueError):
            bump_version.verify_release_tag(REPO_ROOT, "v4.20261399.0", allow_calver=True)
        with self.assertRaises(ValueError):
            bump_version.verify_release_tag(REPO_ROOT, "v4.20261227.01", allow_calver=True)
        with self.assertRaises(ValueError):
            bump_version.verify_release_tag(REPO_ROOT, "v\u0664.\u0662\u0660\u0662\u0666\u0661\u0662\u0662\u0667.\u0660", allow_calver=True)


if __name__ == "__main__":
    unittest.main()
