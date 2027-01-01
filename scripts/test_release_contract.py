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
                p.chmod(0o700)
            sdk = root / "sdk" / "build-tools" / "35.0.0"
            sdk.mkdir(parents=True)
            for tool in ("aapt2", "zipalign", "apksigner"):
                p = sdk / f"{tool}{exe}"
                p.write_text("#!/bin/sh\n", encoding="utf-8")
                p.chmod(0o700)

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
                exe = Path(cmd[0]).name.lower()
                if exe.startswith("aapt2"):
                    vcode = ct_version.version_to_android_code(version)
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=f"package: name='io.shafthq.chaosterm.android' versionCode='{vcode}' versionName='{version}'\napplication-label:'Chaos Terminal'\n",
                        stderr="",
                    )
                if exe.startswith("apksigner"):
                    return subprocess.CompletedProcess(cmd, 0, stdout="Verifies\n", stderr="")
                if cmd[:3] == ["rclone", "lsjson", "--files-only"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(existing_files), stderr="")
                if cmd[:3] == ["rclone", "lsjson", "--dirs-only"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(existing_dirs), stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(rc.subprocess, "run", side_effect=fake_rclone):
                res = rc.publish_flat_drive(
                    dist,
                    remote="gdrive:chaos-terminal",
                    migrate_legacy=True,
                    dry_run=False,
                    aapt2_bin=Path("/usr/bin/aapt2"),
                    apksigner_bin=Path("/usr/bin/apksigner"),
                )

            self.assertTrue(res["ok"])
            copy_indices = [i for i, c in enumerate(commands) if c[:2] == ["rclone", "copy"]]
            check_indices = [i for i, c in enumerate(commands) if c[:3] == ["rclone", "check", "--one-way"]]
            moveto_indices = [i for i, c in enumerate(commands) if c[:2] == ["rclone", "moveto"]]
            self.assertEqual(len(copy_indices), 2)
            self.assertEqual(len(check_indices), 2)
            self.assertLess(copy_indices[0], check_indices[0])
            self.assertLess(check_indices[0], copy_indices[1])
            self.assertLess(copy_indices[1], check_indices[1])
            self.assertEqual(len(moveto_indices), 2)
            self.assertTrue(all(idx > check_indices[1] for idx in moveto_indices))
            self.assertFalse(any("android-release-signing" in " ".join(c) for c in commands))

            # Failed rclone check --one-way must perform ZERO archive moves
            commands_fail: list[list[str]] = []

            def fake_rclone_fail(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                commands_fail.append(cmd)
                exe = Path(cmd[0]).name.lower()
                if exe.startswith("aapt2"):
                    vcode = ct_version.version_to_android_code(version)
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=f"package: name='io.shafthq.chaosterm.android' versionCode='{vcode}' versionName='{version}'\napplication-label:'Chaos Terminal'\n",
                        stderr="",
                    )
                if exe.startswith("apksigner"):
                    return subprocess.CompletedProcess(cmd, 0, stdout="Verifies\n", stderr="")
                if cmd[:3] == ["rclone", "lsjson", "--files-only"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(existing_files), stderr="")
                if cmd[:3] == ["rclone", "check", "--one-way"]:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="1 differences found")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(rc.subprocess, "run", side_effect=fake_rclone_fail):
                with self.assertRaises(RuntimeError) as ctx:
                    rc.publish_flat_drive(
                        dist,
                        remote="gdrive:chaos-terminal",
                        dry_run=False,
                        aapt2_bin=Path("/usr/bin/aapt2"),
                        apksigner_bin=Path("/usr/bin/apksigner"),
                    )
                self.assertIn("refusing to", str(ctx.exception))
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

                # World-writable parent dir rejected (simulated via lstat without creating 0777 dir on disk)
                ww_dir = root / "ww"
                ww_dir.mkdir(mode=0o700)
                ww_jar = ww_dir / "daemon.jar"
                _make_fake_daemon_jar(ww_jar, version)
                real_lstat = os.lstat

                def _fake_ww_lstat(p: object, *, _target: Path = ww_dir) -> os.stat_result:
                    st = real_lstat(p)
                    if Path(os.fspath(p)) == _target:
                        vals = list(st)
                        vals[0] = (st.st_mode & ~0o777) | 0o777
                        return os.stat_result(vals)
                    return st

                with mock.patch.object(rc.os, "lstat", side_effect=_fake_ww_lstat):
                    with self.assertRaises(ValueError):
                        rc.upgrade_local_daemon(ww_jar, home_dir=fake_home, dry_run=True)

            # Failed supervised_upgrade_daemon_jar rolls back previous RELEASE_META.json
            dest_jar = rc.install_autostart.resolve_persistent_jar_path(
                rc.install_autostart.detect_target_os("auto"),
                home_dir=fake_home,
            )
            dest_jar.parent.mkdir(parents=True, exist_ok=True)
            dest_meta = dest_jar.parent / "RELEASE_META.json"
            prev_bytes = b'{"version":"4.20261231.11"}\n'
            dest_meta.write_bytes(prev_bytes)

            # Missing chaosterm-lock.properties with verify_spki_pin=True must fail closed
            with self.assertRaises(FileNotFoundError):
                rc.upgrade_local_daemon(jar, home_dir=fake_home, verify_spki_pin=True, dry_run=False)

            lock_file = (
                rc.install_autostart.resolve_config_base_dir(home_dir=fake_home)
                / "chaos-terminal"
                / "chaosterm-lock.properties"
            )
            lock_file.parent.mkdir(parents=True, exist_ok=True)
            lock_file.write_text("server.spki.sha256=" + ("a" * 64) + "\n", encoding="utf-8")

            with mock.patch.object(rc, "find_valid_jdk", return_value=(root, root / "javac")), \
                 mock.patch.object(
                     rc.install_autostart,
                     "supervised_upgrade_daemon_jar",
                     return_value={"upgraded": False, "rolled_back": True},
                 ) as sup_mock:
                with self.assertRaises(RuntimeError):
                    rc.upgrade_local_daemon(jar, home_dir=fake_home, dry_run=False)
                self.assertEqual(sup_mock.call_args.kwargs["config_file"], lock_file)
            self.assertEqual(dest_meta.read_bytes(), prev_bytes)

    def test_r1_hardening_backslash_zip_dotdot_parent_bool_vcode_and_build_tools_numeric_sort(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. '..' path segment rejected before abspath collapses symlink/..
            with self.assertRaises(ValueError):
                rc._assert_no_symlink_parents(root / "a" / ".." / "b")

            # 2. Backslash traversal & forbidden key entry inside APK fail closed on POSIX
            evil_apk = root / "evil.apk"
            with zipfile.ZipFile(evil_apk, "w") as zf:
                zf.writestr(r"assets\secret.key", b"k")
            with self.assertRaises(RuntimeError):
                rc.verify_android_apk_contract(
                    evil_apk, "4.20270101.6", 400365006, require_signature=False, aapt2_bin=Path("/usr/bin/aapt2")
                )

            # 3. Numeric build-tools version sort picks 35.0.0 over 9.0.0
            self.assertGreater(
                rc._version_sort_key(Path("35.0.0")),
                rc._version_sort_key(Path("9.0.0")),
            )

            # 4. Boolean android_version_code in RELEASE_META.json fails closed
            dist = _make_fake_dist(root, version="4.20270101.6")
            (dist / "RELEASE_META.json").write_text(
                json.dumps({"version": "4.20270101.6", "android_version_code": True}),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError):
                rc.verify_dist_dir(dist, allow_unsigned_apk=True, aapt2_bin=Path("/usr/bin/aapt2"))

            # 5. POSIX FIFO fails closed immediately via O_NONBLOCK (no hang)
            if os.name == "posix" and hasattr(os, "mkfifo"):
                fifo = root / "hang.fifo"
                os.mkfifo(fifo)
                with self.assertRaises(ValueError):
                    rc._open_regular_nofollow(fifo, mode="rb")

            # 6. Daemon JAR duplicate embedded RELEASE_META & drive-letter / traversal entries rejected
            dup_jar = root / "dup.jar"
            _make_fake_daemon_jar(dup_jar, "4.20270101.6")
            with zipfile.ZipFile(dup_jar, "a") as zf:
                zf.writestr(
                    rc.ct_version.EMBEDDED_META_JAR_ENTRY,
                    json.dumps({"version": "4.20270101.6", "android_version_code": 400365006}),
                )
            with self.assertRaises(RuntimeError):
                rc._inspect_daemon_jar_nofollow(dup_jar)

            drive_apk = root / "drive.apk"
            with zipfile.ZipFile(drive_apk, "w") as zf:
                zf.writestr("C:/evil.txt", b"x")
            with self.assertRaises(RuntimeError):
                rc.verify_android_apk_contract(
                    drive_apk, "4.20270101.6", 400365006, require_signature=False, aapt2_bin=Path("/usr/bin/aapt2")
                )

            # 7. Flat remote rejects :v4.YYYYMMDD.N, traversal, and whitespace
            for bad_remote in ("gdrive:v4.20270101.6", "gdrive:chaos-terminal/../other", "gdrive:chaos terminal"):
                with self.assertRaises(ValueError):
                    rc._validate_flat_remote(bad_remote, "archive")

            # 8. World-writable target directory itself rejected (simulated via lstat)
            if os.name == "posix":
                ww_dist = root / "ww_dist"
                ww_dist.mkdir(mode=0o700)
                real_lstat = os.lstat

                def _fake_ww_dist_lstat(p: object, *, _target: Path = ww_dist) -> os.stat_result:
                    st = real_lstat(p)
                    if Path(os.fspath(p)) == _target:
                        vals = list(st)
                        vals[0] = (st.st_mode & ~0o777) | 0o777
                        return os.stat_result(vals)
                    return st

                with mock.patch.object(rc.os, "lstat", side_effect=_fake_ww_dist_lstat):
                    with self.assertRaises(ValueError):
                        rc._assert_no_symlink_parents(ww_dist, check_self=True, reject_world_writable_parent=True)

            # 9. verify_dist_dir rejects --version mismatch & missing android_version_code
            dist_mismatch = _make_fake_dist(root / "m", version="4.20270101.6")
            with self.assertRaises(RuntimeError):
                rc.verify_dist_dir(
                    dist_mismatch,
                    version="4.20270101.7",
                    allow_unsigned_apk=True,
                    aapt2_bin=Path("/usr/bin/aapt2"),
                )
            (dist_mismatch / "RELEASE_META.json").write_text(
                json.dumps({"version": "4.20270101.6"}),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError):
                rc.verify_dist_dir(
                    dist_mismatch,
                    allow_unsigned_apk=True,
                    aapt2_bin=Path("/usr/bin/aapt2"),
                )

            # 10. upgrade_local_daemon honors XDG_CONFIG_HOME when home_dir is None
            if os.name == "posix" and sys.platform != "darwin":
                xdg = root / "xdg_cfg"
                xdg.mkdir(mode=0o700)
                lock = xdg / "chaos-terminal" / "chaosterm-lock.properties"
                lock.parent.mkdir(parents=True, exist_ok=True)
                lock.write_text("server.spki.sha256=" + ("b" * 64) + "\n", encoding="utf-8")
                jar_xdg = _make_fake_dist(root / "xdg_dist", version="4.20270101.6") / "chaos-terminal-daemon-v4.20270101.6.jar"
                with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
                    res_xdg = rc.upgrade_local_daemon(jar_xdg, home_dir=None, dry_run=True)
                self.assertEqual(res_xdg["spki_config_file"], str(lock))

    def test_sealed_apk_allowlist_and_daemon_jar_and_unsealed_rejections(self) -> None:
        version = "4.20270101.8"
        vcode = ct_version.version_to_android_code(version)
        fake_aapt2 = (
            f"package: name='io.shafthq.chaosterm.android' versionCode='{vcode}' versionName='{version}'\n"
            "application-label:'Chaos Terminal'\n"
        )

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            exe = Path(cmd[0]).name.lower()
            if exe.startswith("aapt2"):
                return subprocess.CompletedProcess(cmd, 0, stdout=fake_aapt2, stderr="")
            if exe.startswith("apksigner"):
                return subprocess.CompletedProcess(cmd, 0, stdout="Verifies\n", stderr="")
            if cmd[:3] == ["rclone", "lsjson", "--files-only"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")
            raise AssertionError(f"unexpected cmd: {cmd}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dist = _make_fake_dist(root, version=version)
            apk_name = f"chaos-terminal-v{version}.apk"
            jar_name = f"chaos-terminal-daemon-v{version}.jar"

            # Add legitimate owner-sealed entries inside APK
            with zipfile.ZipFile(dist / apk_name, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"manifest")
                zf.writestr("classes.dex", b"dex\n035\x00")
                zf.writestr("assets/chaosterm-lock.properties", "SERVER_SPKI_SHA256=" + ("a" * 64) + "\n")
                zf.writestr("assets/certs/android-client-mtls.p12", b"fake-pkcs12")
            rc.write_and_verify_sha256sums(dist, [jar_name, apk_name, "RELEASE_META.json"])

            with mock.patch.object(rc.subprocess, "run", side_effect=fake_run):
                # 1. Unsealed mode MUST reject sealed APK assets fail-closed
                with self.assertRaises(RuntimeError):
                    rc.verify_dist_dir(
                        dist,
                        allow_unsigned_apk=True,
                        sealed=False,
                        aapt2_bin=Path("/usr/bin/aapt2"),
                    )

                # 2. Explicit --sealed mode accepts exact allowlisted sealed APK entries
                verified = rc.verify_dist_dir(
                    dist,
                    allow_unsigned_apk=True,
                    sealed=True,
                    aapt2_bin=Path("/usr/bin/aapt2"),
                )
                self.assertTrue(verified["ok"])

                # 3. publish-drive --sealed --dry-run accepts sealed APK
                pub = rc.publish_flat_drive(
                    dist,
                    remote="gdrive:chaos-terminal",
                    dry_run=True,
                    sealed=True,
                    aapt2_bin=Path("/usr/bin/aapt2"),
                    apksigner_bin=Path("/usr/bin/apksigner"),
                )
                self.assertTrue(pub["ok"])

            # 4. Sealed APK MUST STILL reject non-allowlisted secrets/keys (wrong path, other .p12, backslash)
            for bad_entry in (
                "chaosterm-lock.properties",
                "assets/certs/other.p12",
                r"assets\chaosterm-lock.properties",
                "assets/android-release-signing.p12",
            ):
                bad_apk = root / "bad-sealed.apk"
                with zipfile.ZipFile(bad_apk, "w") as zf:
                    zf.writestr("AndroidManifest.xml", b"manifest")
                    zf.writestr("classes.dex", b"dex\n035\x00")
                    zi = zipfile.ZipInfo("placeholder")
                    zi.filename = bad_entry
                    zf.writestr(zi, b"secret")
                with self.assertRaises(RuntimeError, msg=bad_entry):
                    rc.verify_android_apk_contract(
                        bad_apk,
                        version,
                        vcode,
                        require_signature=False,
                        sealed=True,
                        aapt2_bin=Path("/usr/bin/aapt2"),
                    )

            # 5. Daemon JAR MUST ALWAYS reject .p12 and chaosterm-lock.properties even with --sealed
            for jar_secret in ("assets/chaosterm-lock.properties", "assets/certs/android-client-mtls.p12"):
                dist_bad_jar = _make_fake_dist(root / f"jar_{abs(hash(jar_secret))}", version=version)
                with zipfile.ZipFile(dist_bad_jar / jar_name, "a") as zf:
                    zf.writestr(jar_secret, b"secret")
                rc.write_and_verify_sha256sums(dist_bad_jar, [jar_name, apk_name, "RELEASE_META.json"])
                with mock.patch.object(rc.subprocess, "run", side_effect=fake_run):
                    with self.assertRaises(RuntimeError, msg=jar_secret):
                        rc.verify_dist_dir(
                            dist_bad_jar,
                            allow_unsigned_apk=True,
                            sealed=True,
                            aapt2_bin=Path("/usr/bin/aapt2"),
                        )

    def test_canonical_keystore_path_lookup_env_flag_and_legacy_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td) / "home"
            fake_home.mkdir(mode=0o700)
            canonical_dir = fake_home / ".config" / "chaos-terminal" / ".chaosterm-secrets"
            legacy_dir = fake_home / ".chaosterm-secrets"

            clean_env = {
                "CHAOSTERM_ANDROID_KEYSTORE": "",
                "CHAOSTERM_ANDROID_KEYSTORE_PASS_FILE": "",
                "XDG_CONFIG_HOME": "",
                "APPDATA": "",
            }
            with mock.patch.dict(os.environ, clean_env, clear=False), \
                 mock.patch.object(rc.Path, "home", return_value=fake_home):
                # Neither exists -> defaults to canonical ~/.config/chaos-terminal/.chaosterm-secrets
                ks, pw = rc._signing_paths()
                self.assertEqual(ks, canonical_dir / "android-release-signing.p12")
                self.assertEqual(pw, canonical_dir / "android-release-signing.json")

                # Legacy exists while canonical absent -> falls back cleanly to legacy
                legacy_dir.mkdir(parents=True, mode=0o700)
                (legacy_dir / "android-release-signing.p12").write_bytes(b"legacy-ks")
                (legacy_dir / "android-release-signing.pass").write_text("legacy-pw\n", encoding="utf-8")
                ks_leg, pw_leg = rc._signing_paths()
                self.assertEqual(ks_leg, legacy_dir / "android-release-signing.p12")
                self.assertEqual(pw_leg, legacy_dir / "android-release-signing.pass")

                # Canonical exists (.json matches provision_and_lock.py & build-apk.sh) -> takes precedence over legacy
                canonical_dir.mkdir(parents=True, mode=0o700)
                (canonical_dir / "android-release-signing.p12").write_bytes(b"canon-ks")
                (canonical_dir / "android-release-signing.json").write_text('{"alias":"ct"}\n', encoding="utf-8")
                ks_can, pw_can = rc._signing_paths()
                self.assertEqual(ks_can, canonical_dir / "android-release-signing.p12")
                self.assertEqual(pw_can, canonical_dir / "android-release-signing.json")
                self.assertEqual(rc._check_signing_files_readable(), [])

                # Symlinked XDG_CONFIG_HOME must NOT be dereferenced past NOFOLLOW_LINKS
                if os.name == "posix":
                    sym_xdg = Path(td) / "sym_xdg"
                    sym_xdg.symlink_to(fake_home / ".config")
                    with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(sym_xdg)}, clear=False):
                        missing_sym = rc._check_signing_files_readable()
                        self.assertEqual(len(missing_sym), 2)

                # Explicit CLI flag overrides both env and canonical
                explicit_ks = Path(td) / "explicit.p12"
                explicit_pw = Path(td) / "explicit.pass"
                explicit_ks.write_bytes(b"exp")
                explicit_pw.write_text("exp\n", encoding="utf-8")
                with mock.patch.dict(
                    os.environ,
                    {
                        "CHAOSTERM_ANDROID_KEYSTORE": str(legacy_dir / "android-release-signing.p12"),
                        "CHAOSTERM_ANDROID_KEYSTORE_PASS_FILE": str(legacy_dir / "android-release-signing.pass"),
                    },
                    clear=False,
                ):
                    ks_env, pw_env = rc._signing_paths()
                    self.assertEqual(ks_env, legacy_dir / "android-release-signing.p12")
                    self.assertEqual(pw_env, legacy_dir / "android-release-signing.pass")

                    ks_flag, pw_flag = rc._signing_paths(
                        keystore_path=explicit_ks, keystore_pass_file=explicit_pw
                    )
                    self.assertEqual(ks_flag, explicit_ks)
                    self.assertEqual(pw_flag, explicit_pw)


if __name__ == "__main__":
    unittest.main()
