#!/usr/bin/env python3
"""Negative mutation unit tests for scripts/ci/check_xtool_ios_bundle.py (#337)."""
from __future__ import annotations

import pathlib
import plistlib
import shutil
import sys
import tempfile
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
CI_DIR = SCRIPT_DIR / "ci"
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import check_xtool_ios_bundle as gate  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parent


def _copy_apple_fixture(tmp_dir: pathlib.Path) -> pathlib.Path:
    src = REPO_ROOT / "apple-client"
    dst = tmp_dir / "apple-client"
    shutil.copytree(src, dst)
    return tmp_dir


class CheckXtoolIosBundleTests(unittest.TestCase):
    def test_real_repo_passes(self) -> None:
        self.assertEqual(gate.validate(REPO_ROOT), [])

    def test_executable_product_in_package_swift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_apple_fixture(pathlib.Path(tmp))
            pkg = root / gate.PACKAGE_SWIFT
            pkg.write_text(
                pkg.read_text(encoding="utf-8").replace(
                    '.library(name: "ChaosTerminalApp", targets: ["ChaosTerminalApp"])',
                    '.executable(name: "ChaosTerminalApp", targets: ["ChaosTerminalApp"])',
                ),
                encoding="utf-8",
            )
            errs = gate.validate(root)
            self.assertTrue(any("executable" in e.lower() for e in errs), errs)

    def test_xcode_macro_and_missing_dtplatform_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_apple_fixture(pathlib.Path(tmp))
            plist_path = root / gate.INFO_PLIST
            data = plistlib.loads(plist_path.read_bytes())
            data["CFBundleShortVersionString"] = "$(MARKETING_VERSION)"
            data["DTPlatformName"] = "iphonesimulator"
            data["CFBundleExecutable"] = "ChaosTerminalApp"
            plist_path.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_XML))
            errs = gate.validate(root)
            self.assertTrue(any("Xcode" in e for e in errs), errs)
            self.assertTrue(any("DTPlatformName" in e for e in errs), errs)
            self.assertTrue(any("CFBundleExecutable" in e for e in errs), errs)

    def test_banned_hex_in_app_swift_fails(self) -> None:
        bad_hex = "#" + "00" + "5596"
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_apple_fixture(pathlib.Path(tmp))
            app = root / gate.APP_MAIN_SWIFT
            app.write_text(
                app.read_text(encoding="utf-8") + f'\nlet bad = "{bad_hex}"\n',
                encoding="utf-8",
            )
            errs = gate.validate(root)
            self.assertTrue(any("005596" in e for e in errs), errs)

    def test_calver_mismatch_in_plist_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_apple_fixture(pathlib.Path(tmp))
            plist_path = root / gate.INFO_PLIST
            data = plistlib.loads(plist_path.read_bytes())
            data["CFBundleVersion"] = "999999999"
            plist_path.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_XML))
            errs = gate.validate(root)
            self.assertTrue(any("CFBundleVersion" in e for e in errs), errs)

    def test_rfc1918_placeholder_in_app_swift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_apple_fixture(pathlib.Path(tmp))
            app = root / gate.APP_MAIN_SWIFT
            app.write_text(
                app.read_text(encoding="utf-8").replace(
                    "CaliberPairingUriParser.defaultPlaceholderUri",
                    '"chaosterm://pair?host=192.168.1.10&port=9443&spki=..."',
                ),
                encoding="utf-8",
            )
            errs = gate.validate(root)
            self.assertTrue(any("192.168.1.10" in e for e in errs), errs)
            self.assertTrue(any("defaultPlaceholderUri" in e for e in errs), errs)

    def test_legacy_pending_handshake_stub_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_apple_fixture(pathlib.Path(tmp))
            app = root / gate.APP_MAIN_SWIFT
            app.write_text(
                app.read_text(encoding="utf-8") + '\nlet stub = "pending handshake"\n',
                encoding="utf-8",
            )
            errs = gate.validate(root)
            self.assertTrue(any("pending handshake" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
