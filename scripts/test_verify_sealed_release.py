#!/usr/bin/env python3
"""
test_verify_sealed_release.py — Unit Tests for Sealed Release & Drive Bundle Verification Tooling.

100% pure-offline Python 3.10+ stdlib `unittest` suite (zero network calls, zero banned tokens).
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_sealed_release as vsr  # noqa: E402


def _make_valid_jar(path: Path) -> str:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: io.shafthq.chaosterm.server.ChaosDaemonMain\n")
        for bridge in sorted(vsr.REQUIRED_DAEMON_BRIDGES):
            zf.writestr(bridge, f"# stub {bridge}\n")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_valid_apk(path: Path) -> str:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", "<manifest package='io.shafthq.chaosterm.android'/>")
        zf.writestr("classes.dex", b"dex\n035\x00FAKE_DEX")
        zf.writestr("META-INF/CERT.RSA", b"FAKE_PKCS7_BLOCK")
    return hashlib.sha256(path.read_bytes()).hexdigest()


class VerifySealedReleaseTests(unittest.TestCase):
    def test_valid_sealed_bundle_passes_and_preserves_protected_assets_from_prune(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp).resolve()
            jar_path = bundle / "chaos-terminal-v4.2.4-daemon.jar"
            apk_path = bundle / "chaos-terminal-v4.2.4-android-release-signed.apk"
            sbom_path = bundle / "chaos-terminal-v4.2.4-sbom.cdx.json"

            jar_sha = _make_valid_jar(jar_path)
            apk_sha = _make_valid_apk(apk_path)
            sbom_path.write_text('{"bomFormat":"CycloneDX"}\n', encoding="utf-8")
            sbom_sha = hashlib.sha256(sbom_path.read_bytes()).hexdigest()

            sums_text = (
                f"{jar_sha}  {jar_path.name}\n"
                f"{apk_sha}  {apk_path.name}\n"
                f"{sbom_sha}  {sbom_path.name}\n"
            )
            (bundle / "SHA256SUMS.txt").write_text(sums_text, encoding="utf-8")

            # Protected assets + stale v4.2.3 assets
            protected_files = [
                bundle / "android-release-signing.p12",
                bundle / "android-release-signing.json",
                bundle / "android-release-signing.backup.json",
                bundle / "chaos-terminal-device-and-seal-bundle.json",
            ]
            for pf in protected_files:
                pf.write_text("PROTECTED_CONTENT", encoding="utf-8")

            stale_jar = bundle / "chaos-terminal-v4.2.3-daemon.jar"
            stale_apk = bundle / "chaos-terminal-v4.2.3-android-release-signed.apk"
            stale_jar.write_text("OLD_JAR", encoding="utf-8")
            stale_apk.write_text("OLD_APK", encoding="utf-8")

            # Dry-run first: stale files listed, nothing deleted
            out_dry = io.StringIO()
            with redirect_stdout(out_dry):
                rc_dry = vsr.main(
                    [
                        "--bundle-dir",
                        str(bundle),
                        "--version",
                        "v4.2.4",
                        "--json",
                    ]
                )
            self.assertEqual(rc_dry, 0)
            dry_data = json.loads(out_dry.getvalue())
            self.assertTrue(dry_data["ok"])
            self.assertEqual(len(dry_data["verified_artifacts"]), 3)
            self.assertEqual(sorted(dry_data["prune_candidates"]), [stale_apk.name, stale_jar.name])
            self.assertTrue(stale_jar.exists())
            self.assertTrue(stale_apk.exists())
            for pf in protected_files:
                self.assertIn(pf.name, dry_data["preserved_protected_assets"])

            # Apply prune: stale v4.2.3 files deleted, v4.2.4 & protected files untouched
            out_apply = io.StringIO()
            with redirect_stdout(out_apply):
                rc_apply = vsr.main(
                    [
                        "--bundle-dir",
                        str(bundle),
                        "--version",
                        "v4.2.4",
                        "--apply-prune",
                        "--json",
                    ]
                )
            self.assertEqual(rc_apply, 0)
            apply_data = json.loads(out_apply.getvalue())
            self.assertEqual(sorted(apply_data["pruned_files"]), [stale_apk.name, stale_jar.name])
            self.assertFalse(stale_jar.exists())
            self.assertFalse(stale_apk.exists())
            self.assertTrue(jar_path.is_file())
            self.assertTrue(apk_path.is_file())
            self.assertTrue((bundle / "SHA256SUMS.txt").is_file())
            for pf in protected_files:
                self.assertTrue(pf.is_file(), f"Protected asset was unexpectedly removed: {pf}")

    def test_detects_shadow_docx_checksum_and_rclone_lsjson_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp).resolve()
            jar_path = bundle / "chaos-terminal-v4.2.4-daemon.jar"
            jar_sha = _make_valid_jar(jar_path)
            (bundle / "SHA256SUMS.txt").write_text(f"{jar_sha}  {jar_path.name}\n", encoding="utf-8")

            rclone_json = bundle / "drive-lsjson.json"
            rclone_json.write_text(
                json.dumps(
                    [
                        {"Path": "SHA256SUMS.txt", "IsDir": False},
                        {"Path": "SHA256SUMS-v4.2.4.docx", "IsDir": False},
                        {"Path": "android-release-signing.p12", "IsDir": False},
                        {"Path": "chaos-terminal-v4.2.3-daemon.jar", "IsDir": False},
                    ]
                ),
                encoding="utf-8",
            )

            report = vsr.verify_bundle_directory(
                bundle,
                release_tag="v4.2.4",
                rclone_lsjson_path=rclone_json,
            )
            self.assertFalse(report.ok)
            self.assertIn("SHA256SUMS-v4.2.4.docx", report.shadow_checksum_artifacts)
            self.assertIn("SHA256SUMS-v4.2.4.docx", report.prune_candidates)
            self.assertIn("chaos-terminal-v4.2.3-daemon.jar", report.prune_candidates)
            self.assertNotIn("android-release-signing.p12", report.prune_candidates)

    def test_rejects_checksum_mismatch_forbidden_archive_secret_and_refuses_prune(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp).resolve()
            bad_jar = bundle / "chaos-terminal-v4.2.4-daemon.jar"
            with zipfile.ZipFile(bad_jar, "w") as zf:
                for bridge in sorted(vsr.REQUIRED_DAEMON_BRIDGES):
                    zf.writestr(bridge, "# stub\n")
                zf.writestr("chaosterm-lock.properties", "SECRET=1\n")

            wrong_sha = "0" * 64
            (bundle / "SHA256SUMS.txt").write_text(f"{wrong_sha}  {bad_jar.name}\n", encoding="utf-8")
            stale_old = bundle / "chaos-terminal-v4.2.3-daemon.jar"
            stale_old.write_text("OLD", encoding="utf-8")

            err_buf = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err_buf):
                rc = vsr.main(
                    [
                        "--bundle-dir",
                        str(bundle),
                        "--version",
                        "v4.2.4",
                        "--apply-prune",
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertIn("SHA-256 mismatch", err_buf.getvalue())
            self.assertIn("forbidden secret/config entry", err_buf.getvalue())
            self.assertIn("Refusing --apply-prune", err_buf.getvalue())
            self.assertTrue(stale_old.exists())

    def test_rejects_path_traversal_and_verifies_apksigner_invocation(self) -> None:
        with self.assertRaises(ValueError):
            vsr.parse_sha256sums_text(f"{'a' * 64}  ../outside.apk\n")

        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp).resolve()
            apk_path = bundle / "chaos-terminal-v4.2.4-android-release-signed.apk"
            apk_sha = _make_valid_apk(apk_path)
            (bundle / "SHA256SUMS.txt").write_text(f"{apk_sha}  {apk_path.name}\n", encoding="utf-8")

            with (
                mock.patch("verify_sealed_release.shutil.which", side_effect=lambda b: f"/usr/bin/{b}"),
                mock.patch(
                    "verify_sealed_release.subprocess.run",
                    return_value=mock.Mock(returncode=0, stdout="Verifies\n", stderr=""),
                ) as run_mock,
            ):
                report = vsr.verify_bundle_directory(bundle, verify_signatures=True)
            self.assertTrue(report.ok, msg=report.errors)
            self.assertTrue(report.verified_artifacts[0].signature_verified)
            run_mock.assert_called_once()
            self.assertEqual(run_mock.call_args[0][0][:2], ["/usr/bin/apksigner", "verify"])

    def test_hardening_dot_path_lsjson_traversal_unmanifested_current_tag_case_and_missing_jarsigner(self) -> None:
        # 1) Reject "." and traversal in validate_safe_relative_filename
        for bad in (".", "./", "../foo.apk", "/tmp/abs.jar", "a/../b.jar", ""):
            with self.assertRaises(ValueError, msg=bad):
                vsr.validate_safe_relative_filename(bad)

        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp).resolve()
            jar_path = bundle / "chaos-terminal-v4.2.4-daemon.jar"
            jar_sha = _make_valid_jar(jar_path)
            (bundle / "SHA256SUMS.txt").write_text(f"{jar_sha}  {jar_path.name}\n", encoding="utf-8")

            # 2) Unmanifested current-tag file must NOT be pruned; case-variant protected asset must be preserved
            notes_current = bundle / "chaos-terminal-v4.2.4-notes.txt"
            notes_current.write_text("release notes\n", encoding="utf-8")
            case_protected = bundle / "Lock-Bundle-v4.2.3.json"
            case_protected.write_text("{}\n", encoding="utf-8")
            stale_rc = bundle / "chaos-terminal-v4.2.3-rc1-daemon.jar"
            stale_rc.write_text("old rc\n", encoding="utf-8")

            rep = vsr.verify_bundle_directory(bundle, release_tag="v4.2.4", apply_prune=True)
            self.assertTrue(rep.ok, msg=rep.errors)
            self.assertEqual(rep.pruned_files, [stale_rc.name])
            self.assertTrue(notes_current.is_file())
            self.assertTrue(case_protected.is_file())
            self.assertFalse(stale_rc.exists())

            # 3) --rclone-lsjson traversal must fail closed
            bad_lsjson = bundle / "bad-lsjson.json"
            bad_lsjson.write_text(json.dumps([{"Path": "../outside-v4.2.3.jar", "IsDir": False}]), encoding="utf-8")
            rep_ls = vsr.verify_bundle_directory(bundle, release_tag="v4.2.4", rclone_lsjson_path=bad_lsjson)
            self.assertFalse(rep_ls.ok)
            self.assertTrue(any("Path traversal" in e for e in rep_ls.errors), msg=rep_ls.errors)

            # 4) Missing jarsigner fails closed when --verify-signatures is requested for a .jar
            with mock.patch("verify_sealed_release.shutil.which", return_value=None):
                rep_sig = vsr.verify_bundle_directory(bundle, verify_signatures=True)
            self.assertFalse(rep_sig.ok)
            self.assertTrue(any("jarsigner" in e for e in rep_sig.errors), msg=rep_sig.errors)

            # 4b) Unsigned JAR where OpenJDK `jarsigner -verify -strict` exits 0 with "jar is unsigned." MUST fail
            with (
                mock.patch("verify_sealed_release.shutil.which", return_value="/usr/bin/jarsigner"),
                mock.patch(
                    "verify_sealed_release.subprocess.run",
                    return_value=mock.Mock(returncode=0, stdout="jar is unsigned.\n", stderr=""),
                ),
            ):
                rep_unsigned = vsr.verify_bundle_directory(bundle, verify_signatures=True)
            self.assertFalse(rep_unsigned.ok)
            self.assertFalse(rep_unsigned.verified_artifacts[0].signature_verified)
            self.assertTrue(any("jarsigner -verify failed" in e for e in rep_unsigned.errors), msg=rep_unsigned.errors)

            # 4c) Unsafe --checksum-file path traversal fails closed
            rep_bad_sums = vsr.verify_bundle_directory(bundle, checksum_filename="../SHA256SUMS.txt")
            self.assertFalse(rep_bad_sums.ok)

            # 5) Nested .chaosterm-secrets or lock-bundle-*.json inside archive is rejected
            leaky_zip = bundle / "leaky-bundle.zip"
            with zipfile.ZipFile(leaky_zip, "w") as zf:
                zf.writestr(".chaosterm-secrets/key.txt", "SECRET")
                zf.writestr("lock-bundle-prod.json", "{}")
            leaky_sha = hashlib.sha256(leaky_zip.read_bytes()).hexdigest()
            (bundle / "SHA256SUMS.txt").write_text(f"{leaky_sha}  {leaky_zip.name}\n", encoding="utf-8")
            rep_leak = vsr.verify_bundle_directory(bundle)
            self.assertFalse(rep_leak.ok)
            self.assertGreaterEqual(len(rep_leak.errors), 2)

    def test_sealed_apk_allowlist_permits_exact_apk_entries_only_and_still_rejects_jar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp).resolve()
            apk_path = bundle / "chaos-terminal-v4.20270101.8.apk"
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("AndroidManifest.xml", "<manifest/>")
                zf.writestr("classes.dex", b"dex\n035\x00FAKE")
                zf.writestr("assets/chaosterm-lock.properties", "KEY=VAL\n")
                zf.writestr("assets/certs/android-client-mtls.p12", b"P12")
            apk_sha = hashlib.sha256(apk_path.read_bytes()).hexdigest()
            (bundle / "SHA256SUMS.txt").write_text(f"{apk_sha}  {apk_path.name}\n", encoding="utf-8")

            self.assertFalse(vsr.verify_bundle_directory(bundle, sealed_apk=False).ok)
            self.assertTrue(vsr.verify_bundle_directory(bundle, sealed_apk=True).ok)

            # Daemon JAR with identical paths MUST still fail even when sealed_apk=True
            jar_path = bundle / "chaos-terminal-daemon-v4.20270101.8.jar"
            with zipfile.ZipFile(jar_path, "w") as zf:
                for bridge in sorted(vsr.REQUIRED_DAEMON_BRIDGES):
                    zf.writestr(bridge, "# stub\n")
                zf.writestr("assets/chaosterm-lock.properties", "KEY=VAL\n")
            jar_sha = hashlib.sha256(jar_path.read_bytes()).hexdigest()
            (bundle / "SHA256SUMS.txt").write_text(
                f"{apk_sha}  {apk_path.name}\n{jar_sha}  {jar_path.name}\n",
                encoding="utf-8",
            )
            rep = vsr.verify_bundle_directory(bundle, sealed_apk=True)
            self.assertFalse(rep.ok)
            self.assertTrue(any(jar_path.name in e for e in rep.errors), rep.errors)


if __name__ == "__main__":
    unittest.main(verbosity=2)
