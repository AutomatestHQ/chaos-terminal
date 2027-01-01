#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit and CLI tests for Chaos Terminal D25-A release contract (scripts/release/release_contract.py)."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "release"))

import ct_version  # noqa: E402
import release_contract as rc  # noqa: E402
import verify_sealed_release  # noqa: E402


def _make_fake_daemon_jar(jar_path: Path, version: str) -> None:
    vcode = ct_version.version_to_android_code(version)
    meta = {"schema_version": 1, "version": version, "android_version_code": vcode, "major": 4}
    with zipfile.ZipFile(jar_path, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: io.shafthq.chaosterm.server.ChaosDaemonMain\n")
        zf.writestr(ct_version.EMBEDDED_META_JAR_ENTRY, json.dumps(meta, sort_keys=True) + "\n")
        for bridge in sorted(verify_sealed_release.REQUIRED_DAEMON_BRIDGES):
            zf.writestr(bridge, "# bridge\n")


def _make_fake_dist(root: Path, version: str = "4.20270101.2") -> Path:
    dist = root / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    vcode = ct_version.version_to_android_code(version)
    jar_name = f"chaos-terminal-daemon-v{version}.jar"
    apk_name = f"chaos-terminal-v{version}.apk"
    _make_fake_daemon_jar(dist / jar_name, version)
    with zipfile.ZipFile(dist / apk_name, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("classes.dex", b"dex\n035\x00")
    meta = {"schema_version": 1, "version": version, "android_version_code": vcode, "major": 4}
    (dist / "RELEASE_META.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    rc.write_and_verify_sha256sums(dist, [jar_name, apk_name, "RELEASE_META.json"])
    return dist


class ReleaseContractTest(unittest.TestCase):
    def test_preflight_validates_jdk_build_tools_calver_and_rejects_shallow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jdk_dir = root / "jdk-21"
            (jdk_dir / "bin").mkdir(parents=True)
            exe = ".exe" if os.name == "nt" else ""
            for tool in ("java", "javac"):
                p = jdk_dir / "bin" / f"{tool}{exe}"
                p.write_text("#!/bin/sh\n", encoding="utf-8")
                p.chmod(0o755)
            sdk = root / "sdk" / "build-tools" / "35.0.0"
            sdk.mkdir(parents=True)
            for tool in ("aapt2", "zipalign", "apksigner"):
                p = sdk / f"{tool}{exe}"
                p.write_text("#!/bin/sh\n", encoding="utf-8")
                p.chmod(0o755)

            with mock.patch.dict(
                os.environ,
                {"JAVA_HOME": str(jdk_dir), "ANDROID_HOME": str(root / "sdk"), "ANDROID_SDK_ROOT": ""},
                clear=False,
            ):
                res = rc.run_preflight(ROOT, version="4.20270101.2", skip_signing_check=True)
            self.assertTrue(res["ok"])
            self.assertEqual(res["version"], "4.20270101.2")
            self.assertEqual(res["version_code"], 400365002)

            shallow_proc = subprocess.CompletedProcess([], 0, stdout="true\n", stderr="")
            with mock.patch.object(rc.subprocess, "run", return_value=shallow_proc):
                with self.assertRaises(RuntimeError) as ctx:
                    rc.run_preflight(ROOT, skip_signing_check=True)
                self.assertIn("Shallow git clone", str(ctx.exception))

    def test_build_sealed_and_verify_with_nofollow_parent_and_idsig_guards(self) -> None:
        version = "4.20270101.3"
        vcode = ct_version.version_to_android_code(version)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_jar = root / "raw-daemon.jar"
            with zipfile.ZipFile(src_jar, "w") as zf:
                zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
                for bridge in sorted(verify_sealed_release.REQUIRED_DAEMON_BRIDGES):
                    zf.writestr(bridge, "# bridge\n")
            src_apk = root / "raw.apk"
            with zipfile.ZipFile(src_apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"manifest")
                zf.writestr("classes.dex", b"dex\n035\x00")

            dist = root / "dist"
            built = rc.build_sealed_release(
                repo_root=ROOT,
                dist_dir=dist,
                version=version,
                daemon_jar=src_jar,
                apk_path=src_apk,
                skip_maven=True,
                skip_apk=True,
            )
            self.assertTrue(built["ok"])

            fake_aapt2 = (
                f"package: name='io.shafthq.chaosterm.android' versionCode='{vcode}' versionName='{version}'\n"
                "application-label:'Chaos Terminal'\n"
            )

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                exe = Path(cmd[0]).name.lower()
                if exe.startswith("aapt2"):
                    return subprocess.CompletedProcess(cmd, 0, stdout=fake_aapt2, stderr="")
                if exe.startswith("apksigner"):
                    self.assertIn("--min-sdk-version", cmd)
                    self.assertIn("29", cmd)
                    return subprocess.CompletedProcess(cmd, 0, stdout="Verifies\n", stderr="")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with mock.patch.object(rc.subprocess, "run", side_effect=fake_run):
                verified = rc.verify_dist_dir(
                    dist,
                    aapt2_bin=Path("/usr/bin/aapt2"),
                    apksigner_bin=Path("/usr/bin/apksigner"),
                )
            self.assertTrue(verified["ok"])
            self.assertTrue(verified["apk"]["signature_verified"])
            self.assertEqual(verified["daemon_jar"]["embedded_version"], version)

            # .idsig sidecar in dist_dir must fail closed
            (dist / f"chaos-terminal-v{version}.apk.idsig").write_bytes(b"sig")
            with self.assertRaises(RuntimeError):
                rc.verify_dist_dir(dist, allow_unsigned_apk=True, aapt2_bin=Path("/usr/bin/aapt2"))
            (dist / f"chaos-terminal-v{version}.apk.idsig").unlink()

            # Symlinked parent directory must fail closed (NOFOLLOW_LINKS parent check)
            if os.name == "posix":
                sym_parent = root / "sym-dist"
                sym_parent.symlink_to(dist)
                with self.assertRaises(ValueError):
                    rc.verify_dist_dir(sym_parent, allow_unsigned_apk=True, aapt2_bin=Path("/usr/bin/aapt2"))

    def test_publish_flat_drive_enforces_one_way_check_before_archive_and_protects_secrets(self) -> None:
        version = "4.20270101.4"
        with tempfile.TemporaryDirectory() as td:
            dist = _make_fake_dist(Path(td), version=version)

            with self.assertRaises(ValueError):
                rc.publish_flat_drive(dist, remote="gdrive:chaos-terminal/v4.20270101.4", dry_run=True)
            with self.assertRaises(ValueError):
                rc.publish_flat_drive(dist, remote="-flag:evil", dry_run=True)

            existing_files = [
                {"Name": "chaos-terminal-v4.20261231.11-aaaaaaaa.apk"},
                {"Name": "chaos-terminal-daemon-v4.20261231.11-bbbbbbbb.jar"},
                {"Name": "android-release-signing.p12"},
                {"Name": "RELEASE_META.json"},
                {"Name": "SHA256SUMS.txt"},
            ]
            existing_dirs = [{"Name": "v4.20261231.11"}, {"Name": "archived-superseded"}]
            commands: list[list[str]] = []

            def fake_rclone(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                commands.append(cmd)
                if cmd[:3] == ["rclone", "lsjson", "--files-only"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(existing_files), stderr="")
                if cmd[:3] == ["rclone", "lsjson", "--dirs-only"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(existing_dirs), stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(rc.subprocess, "run", side_effect=fake_rclone):
                res = rc.publish_flat_drive(dist, remote="gdrive:chaos-terminal", migrate_legacy=True, dry_run=False)

            self.assertTrue(res["ok"])
            copy_idx = next(i for i, c in enumerate(commands) if c[:2] == ["rclone", "copy"])
            check_idx = next(i for i, c in enumerate(commands) if c[:3] == ["rclone", "check", "--one-way"])
            moveto_indices = [i for i, c in enumerate(commands) if c[:2] == ["rclone", "moveto"]]
            self.assertLess(copy_idx, check_idx)
            self.assertEqual(len(moveto_indices), 2)
            self.assertTrue(all(idx > check_idx for idx in moveto_indices))
            self.assertFalse(any("android-release-signing" in " ".join(c) for c in commands))

            # Failed rclone check --one-way must perform ZERO archive moves
            commands_fail: list[list[str]] = []

            def fake_rclone_fail(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                commands_fail.append(cmd)
                if cmd[:3] == ["rclone", "lsjson", "--files-only"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(existing_files), stderr="")
                if cmd[:3] == ["rclone", "check", "--one-way"]:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="1 differences found")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(rc.subprocess, "run", side_effect=fake_rclone_fail):
                with self.assertRaises(RuntimeError) as ctx:
                    rc.publish_flat_drive(dist, remote="gdrive:chaos-terminal", dry_run=False)
                self.assertIn("refusing to archive", str(ctx.exception))
            self.assertFalse(any(c[:2] == ["rclone", "moveto"] for c in commands_fail))

    def test_upgrade_local_dry_run_nofollow_world_writable_and_meta_rollback(self) -> None:
        version = "4.20270101.5"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dist = _make_fake_dist(root, version=version)
            jar = dist / f"chaos-terminal-daemon-v{version}.jar"
            fake_home = root / "home"
            fake_home.mkdir(mode=0o700)

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = rc.main([
                    "upgrade-local",
                    "--daemon-jar", str(jar),
                    "--home-dir", str(fake_home),
                    "--dry-run",
                    "--json",
                ])
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["version"], version)

            # Symlink candidate JAR rejected (O_NOFOLLOW)
            if os.name == "posix":
                sym_jar = root / "link.jar"
                sym_jar.symlink_to(jar)
                with self.assertRaises(ValueError):
                    rc.upgrade_local_daemon(sym_jar, home_dir=fake_home, dry_run=True)

                # World-writable parent dir rejected
                ww_dir = root / "ww"
                ww_dir.mkdir()
                os.chmod(ww_dir, 0o777)
                ww_jar = ww_dir / "daemon.jar"
                _make_fake_daemon_jar(ww_jar, version)
                try:
                    with self.assertRaises(ValueError):
                        rc.upgrade_local_daemon(ww_jar, home_dir=fake_home, dry_run=True)
                finally:
                    os.chmod(ww_dir, 0o700)

            # Failed supervised_upgrade_daemon_jar rolls back previous RELEASE_META.json
            dest_jar = rc.install_autostart.resolve_persistent_jar_path(
                "windows" if os.name == "nt" else ("macos" if sys.platform == "darwin" else "linux"),
                home_dir=fake_home,
            )
            dest_jar.parent.mkdir(parents=True, exist_ok=True)
            dest_meta = dest_jar.parent / "RELEASE_META.json"
            prev_bytes = b'{"version":"4.20261231.11"}\n'
            dest_meta.write_bytes(prev_bytes)

            with mock.patch.object(rc, "find_valid_jdk", return_value=(root, root / "javac")), \
                 mock.patch.object(
                     rc.install_autostart,
                     "supervised_upgrade_daemon_jar",
                     return_value={"upgraded": False, "rolled_back": True},
                 ):
                with self.assertRaises(RuntimeError):
                    rc.upgrade_local_daemon(jar, home_dir=fake_home, dry_run=False)
            self.assertEqual(dest_meta.read_bytes(), prev_bytes)


if __name__ == "__main__":
    unittest.main()
