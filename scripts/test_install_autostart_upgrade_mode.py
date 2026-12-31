#!/usr/bin/env python3
"""Unit tests for ChaosTerminal autostart mode preservation, hs_err redirection, and lock migration."""

from __future__ import annotations

from pathlib import Path
import os
import sys
import tempfile
import unittest
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import install_autostart as ia  # noqa: E402


class AutostartUpgradeModeTests(unittest.TestCase):
    def test_preserves_existing_mode_redirects_hs_err_and_migrates_embedded_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            home = root / "home"
            pkg = root / "pkg"
            home.mkdir(parents=True, exist_ok=True)
            pkg.mkdir(parents=True, exist_ok=True)
            jar = pkg / "chaos-terminal-daemon.jar"
            with zipfile.ZipFile(jar, "w") as zf:
                zf.writestr("certs/chaos-server-mtls.p12", b"FAKE_P12_BYTES")
                zf.writestr("chaosterm-lock.properties", "locked=true\nCHAOS_SERVER_PORT=9443\n")

            systemd_dir = home / ".config" / "systemd" / "user"
            systemd_dir.mkdir(parents=True, exist_ok=True)
            unit_file = systemd_dir / ia.SYSTEMD_SERVICE_NAME
            unit_file.write_text(
                "[Service]\nExecStart=/usr/bin/java -jar /tmp/old.jar --internet-tunnel\n",
                encoding="utf-8",
            )
            self.assertEqual(ia.detect_existing_systemd_mode(unit_file), "internet-tunnel")

            ia.stage_persistent_daemon_jar(jar, "linux", home_dir=home)
            rc = ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--daemon-jar",
                    str(jar),
                    "--migrate-embedded-lock",
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc, 0)
            rendered = unit_file.read_text(encoding="utf-8")
            self.assertIn("--internet-tunnel", rendered)
            self.assertIn("-XX:ErrorFile=", rendered)
            self.assertIn("hs_err_pid%%p.log", rendered)
            lock_dst = home / ".config" / "chaos-terminal" / "chaosterm-lock.properties"
            p12_dst = home / ".config" / "chaos-terminal" / "chaos-server-mtls.p12"
            self.assertTrue(lock_dst.is_file())
            self.assertTrue(p12_dst.is_file())
            if os.name != "nt":
                self.assertEqual((lock_dst.stat().st_mode & 0o777), 0o600)
                self.assertEqual((p12_dst.stat().st_mode & 0o777), 0o600)
            self.assertIn(f"SERVER_KEYSTORE_PATH={p12_dst}", lock_dst.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
