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
import zipfile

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

    def test_embed_release_meta_in_jar_deterministic_idempotent_and_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta_path = root / "RELEASE_META.json"
            meta_payload = {
                "schema_version": 1,
                "version": "4.20260115.0",
                "release_tag": "v4.20260115.0",
                "commit_sha": "a" * 40,
                "commit_utc": "2026-01-15T10:00:00Z",
                "android_version_code": ct_version.version_to_android_code("4.20260115.0"),
            }
            meta_path.write_text(json.dumps(meta_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            def _make_base_jar(dest: Path) -> None:
                with zipfile.ZipFile(dest, "w") as zf:
                    info = zipfile.ZipInfo("META-INF/MANIFEST.MF", date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.create_system = 0
                    info.external_attr = 0o644 << 16
                    zf.writestr(info, b"Manifest-Version: 1.0\r\nImplementation-Version: 4.3.5\r\n")

            jar_a = root / "a.jar"
            jar_b = root / "b.jar"
            _make_base_jar(jar_a)
            _make_base_jar(jar_b)

            # Vary filesystem mtimes on metadata and jar inputs; output bytes must stay identical.
            os.utime(meta_path, (1_700_000_000, 1_700_000_000))
            res_a = ct_version.embed_release_meta_in_jar(jar_a, meta_path)
            self.assertEqual(res_a["entry"], ct_version.EMBEDDED_META_JAR_ENTRY)
            self.assertEqual(res_a["date_time"], "1980-01-01T00:00:00Z")
            bytes_a = jar_a.read_bytes()

            os.utime(meta_path, (1_760_000_000, 1_760_000_000))
            ct_version.embed_release_meta_in_jar(jar_b, meta_path)
            self.assertEqual(jar_b.read_bytes(), bytes_a)

            with zipfile.ZipFile(jar_a, "r") as zf:
                entries = [i.filename for i in zf.infolist()]
                self.assertEqual(entries.count(ct_version.EMBEDDED_META_JAR_ENTRY), 1)
                embedded_info = zf.getinfo(ct_version.EMBEDDED_META_JAR_ENTRY)
                self.assertEqual(embedded_info.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual(zf.read(embedded_info), meta_path.read_bytes())
                manifest_text = zf.read("META-INF/MANIFEST.MF").decode("utf-8")
                self.assertIn("Implementation-Version: 4.20260115.0\r\n", manifest_text)
                self.assertNotIn("Implementation-Version: 4.3.5", manifest_text)

            # Re-embedding replaces existing entry cleanly with no duplicates.
            ct_version.embed_release_meta_in_jar(jar_a, meta_path)
            with zipfile.ZipFile(jar_a, "r") as zf:
                entries = [i.filename for i in zf.infolist()]
                self.assertEqual(entries.count(ct_version.EMBEDDED_META_JAR_ENTRY), 1)
            self.assertEqual(jar_a.read_bytes(), bytes_a)

            # Reject tampered metadata.
            tampered_meta = root / "TAMPERED.json"
            tampered_meta.write_text(
                json.dumps({"version": "4.20260115.0", "android_version_code": 400_000_001}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                ct_version.embed_release_meta_in_jar(jar_a, tampered_meta)

            # Reject symlinked JAR target.
            if hasattr(os, "symlink"):
                sym_jar = root / "sym.jar"
                try:
                    os.symlink(jar_a, sym_jar)
                except OSError:
                    sym_jar = None
                if sym_jar is not None:
                    with self.assertRaises(ValueError):
                        ct_version.embed_release_meta_in_jar(sym_jar, meta_path)

            # Reject FIFO JAR target without blocking.
            if hasattr(os, "mkfifo"):
                fifo_jar = root / "fifo.jar"
                os.mkfifo(fifo_jar)
                with self.assertRaises(ValueError):
                    ct_version.embed_release_meta_in_jar(fifo_jar, meta_path)

            # Verify CLI --embed-in-jar works end-to-end.
            jar_cli = root / "cli.jar"
            _make_base_jar(jar_cli)
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts" / "ct_version.py"), "--embed-in-jar", str(jar_cli), str(meta_path)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(json.loads(proc.stdout)["entry"], ct_version.EMBEDDED_META_JAR_ENTRY)
            self.assertEqual(jar_cli.read_bytes(), bytes_a)

    def test_verify_release_tag_calver_major_monotonicity_and_match_head(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            isolated = Path(td) / "non-git"
            isolated.mkdir()
            # Wrong major rejected even outside git.
            with self.assertRaisesRegex(ValueError, "major"):
                bump_version.verify_release_tag(isolated, "v5.20260115.0", allow_calver=True)
            # --match-head fails closed in non-git dir.
            with self.assertRaisesRegex(ValueError, "full non-shallow git checkout"):
                bump_version.verify_release_tag(isolated, "v4.20260115.0", allow_calver=True, match_head=True)
            # CLI --match-head also fails closed in non-git dir.
            cli_fail = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "bump_version.py"),
                    "--repo-root",
                    str(isolated),
                    "--verify-release-tag",
                    "v4.20260115.0",
                    "--allow-calver",
                    "--match-head",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cli_fail.returncode, 0)

            repo = Path(td) / "git-repo"
            repo.mkdir()
            _git(repo, "init")
            _git(repo, "config", "user.email", "calver@example.com")
            _git(repo, "config", "user.name", "CalVer Test")
            (repo / "README").write_text("init\n", encoding="utf-8")
            _git(repo, "add", "README")
            _git(
                repo,
                "commit",
                "-m",
                "init",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-01-15T10:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-01-15T10:00:00Z",
                },
            )
            # Exact HEAD match succeeds and sets head_verified=True.
            ok = bump_version.verify_release_tag(repo, "v4.20260115.0", allow_calver=True, match_head=True)
            self.assertTrue(ok["ok"])
            self.assertTrue(ok["head_verified"])
            # Mismatched HEAD tag fails closed.
            with self.assertRaisesRegex(ValueError, "HEAD-derived"):
                bump_version.verify_release_tag(repo, "v4.20260116.0", allow_calver=True, match_head=True)
            # Non-monotonic older CalVer tag vs newer existing git tag fails closed.
            _git(repo, "tag", "v4.20260120.0")
            with self.assertRaisesRegex(ValueError, "strictly newer"):
                bump_version.verify_release_tag(repo, "v4.20260115.0", allow_calver=True, match_head=True)
            with self.assertRaisesRegex(ValueError, "strictly newer"):
                bump_version.verify_release_tag(repo, "v4.20260119.0", allow_calver=True, match_head=False)
            same_tag = bump_version.verify_release_tag(repo, "v4.20260120.0", allow_calver=True, match_head=False)
            self.assertTrue(same_tag["ok"])
            self.assertFalse(same_tag["head_verified"])

    def test_release_daily_workflow_contract(self) -> None:
        wf_text = (REPO_ROOT / ".github" / "workflows" / "release-daily.yml").read_text(encoding="utf-8")
        self.assertIn("--verify-release-tag \"$TAG\" --allow-calver --match-head", wf_text)
        self.assertIn("id: check_existing", wf_text)
        self.assertIn("already_exists=true", wf_text)
        self.assertIn("already_exists=false", wf_text)
        self.assertGreaterEqual(wf_text.count("if: steps.check_existing.outputs.already_exists != 'true'"), 4)
        # Final pre-publish race protection remains inside Publish Daily GitHub Release.
        pub_idx = wf_text.index("name: Publish Daily GitHub Release (idempotent)")
        self.assertIn('gh release view "$TAG"', wf_text[pub_idx:])
        # Deterministic embedding replaces jar uf overlay.
        self.assertIn("python3 scripts/ct_version.py --embed-in-jar", wf_text)
        self.assertNotIn("jar uf ", wf_text)
        self.assertNotIn("jar-overlay", wf_text)
        # Zero-secret macOS-15 xtool .ipa build job & CalVer plist stamping.
        self.assertIn("build-ios-ipa:", wf_text)
        self.assertIn("macos-15", wf_text)
        self.assertIn("xtool dev build -c release --ipa", wf_text)
        self.assertIn("--stamp-ios-plist", wf_text)

    def test_stamp_ios_plist_calver_and_fail_closed_guards(self) -> None:
        import plistlib

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plist_path = root / "Info.xtool.plist"
            base_plist = {
                "CFBundleDisplayName": "Chaos Terminal",
                "CFBundleIdentifier": "io.shafthq.chaosterm.ios",
                "CFBundleShortVersionString": "4.20260101.0",
                "CFBundleVersion": "400000000",
                "DTPlatformName": "iphoneos",
            }
            plist_path.write_bytes(plistlib.dumps(base_plist, fmt=plistlib.FMT_XML))

            meta_path = root / "RELEASE_META.json"
            meta_payload = {
                "schema_version": 1,
                "version": "4.20261230.2",
                "release_tag": "v4.20261230.2",
                "commit_sha": "a" * 40,
                "commit_utc": "2026-12-30T12:00:00Z",
                "android_version_code": ct_version.version_to_android_code("4.20261230.2"),
            }
            meta_path.write_text(json.dumps(meta_payload), encoding="utf-8")

            res = ct_version.stamp_ios_plist(root, plist_path, meta_path)
            self.assertEqual(res["CFBundleShortVersionString"], "4.20261230.2")
            self.assertEqual(res["CFBundleVersion"], str(meta_payload["android_version_code"]))
            loaded = plistlib.loads(plist_path.read_bytes())
            self.assertEqual(loaded["CFBundleShortVersionString"], "4.20261230.2")
            self.assertEqual(loaded["CFBundleVersion"], str(meta_payload["android_version_code"]))
            self.assertEqual(loaded["DTPlatformName"], "iphoneos")

            # Reject Xcode macro in plist
            macro_plist = dict(base_plist, CFBundleShortVersionString="$(MARKETING_VERSION)")
            plist_path.write_bytes(plistlib.dumps(macro_plist, fmt=plistlib.FMT_XML))
            with self.assertRaisesRegex(ValueError, "Xcode"):
                ct_version.stamp_ios_plist(root, plist_path, meta_path)

            # Reject CFBundleExecutable in plist (owned by xtool)
            exec_plist = dict(base_plist, CFBundleExecutable="ChaosTerminalApp")
            plist_path.write_bytes(plistlib.dumps(exec_plist, fmt=plistlib.FMT_XML))
            with self.assertRaisesRegex(ValueError, "CFBundleExecutable"):
                ct_version.stamp_ios_plist(root, plist_path, meta_path)

            # Reject missing or wrong DTPlatformName
            wrong_plat = dict(base_plist, DTPlatformName="macosx")
            plist_path.write_bytes(plistlib.dumps(wrong_plat, fmt=plistlib.FMT_XML))
            with self.assertRaisesRegex(ValueError, "DTPlatformName"):
                ct_version.stamp_ios_plist(root, plist_path, meta_path)


if __name__ == "__main__":
    unittest.main()
