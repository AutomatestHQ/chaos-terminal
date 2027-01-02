#!/usr/bin/env python3
"""Cross-OS mocked unit tests and README parity checks for scripts/install_and_sign.py (#337)."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import install_and_sign as installer  # noqa: E402


class InstallAndSignTests(unittest.TestCase):
    def _fake_run(self, recorded_cmds: list[list[str]]):
        def _runner(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            timeout: int = 30,
            env: dict[str, str] | None = None,
        ) -> subprocess.CompletedProcess[str]:
            recorded_cmds.append(list(cmd))
            if "which" in cmd and "xtool" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="/usr/local/bin/xtool\n", stderr="")
            if "wslpath" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="/mnt/c/Users/dev/app.ipa\n", stderr="")
            if "auth" in cmd and "status" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=(
                        'Signed in as apple_id="alice@example.com" account="Alice Dev" '
                        "team_id=ABC1234567 token=0123456789abcdef0123456789abcdef "
                        "Authorization: Bearer super_secret_opaque_tok_98765 "
                        "Authorization: Basic dXNlcjpwYXNzMTIzNA==\n"
                    ),
                    stderr="",
                )
            if "devices" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="iPhone 15 Pro udid=00008110-001234567890ABCD\n",
                    stderr="",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")

        return _runner

    def test_auth_and_device_redaction_strips_sensitive_fields_and_jwts(self) -> None:
        fake_jwt = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJzdWIiOiI5ODc2NTQzMiJ9", "signature1234"])
        raw = (
            'Logged in apple_id="dev@example.com" account="Secret User" team_id=TEAM998877 '
            "token=abcdef0123456789abcdef0123456789 udid=00008110-001234567890ABCD "
            "uuid=123e4567-e89b-12d3-a456-426614174000 "
            "Authorization: Bearer super_secret_opaque_tok_98765 "
            "Authorization: Basic dXNlcjpwYXNzMTIzNA== "
            f"Bearer {fake_jwt}"
        )
        redacted = installer.redact_auth_status(raw)
        for leak in (
            "dev@example.com",
            "Secret User",
            "TEAM998877",
            "abcdef0123456789abcdef0123456789",
            "00008110-001234567890ABCD",
            "123e4567-e89b-12d3-a456-426614174000",
            "super_secret_opaque_tok_98765",
            "dXNlcjpwYXNzMTIzNA==",
            "signature1234",
            fake_jwt,
        ):
            self.assertNotIn(leak, redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_all_platforms_dry_run_and_non_wait_devices_flag(self) -> None:
        for plat, expected_bridge in (
            ("linux", "usbmuxd"),
            ("macos", "xcrun"),
            ("windows", "usbipd"),
            ("wsl2", "usbmuxd"),
        ):
            with self.subTest(platform=plat):
                recorded: list[list[str]] = []
                which_map = {
                    "java": "/usr/bin/java",
                    "xtool": "/usr/local/bin/xtool",
                    "wsl.exe": "C:\\Windows\\System32\\wsl.exe",
                    "adb": "/usr/bin/adb",
                    "zip": "/usr/bin/zip",
                    "unzip": "/usr/bin/unzip",
                    expected_bridge: f"/usr/bin/{expected_bridge}",
                }
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = installer.main(
                        ["--choice", "5", "--non-interactive", "--dry-run", "--json", "--platform", plat],
                        which_fn=lambda name: which_map.get(name),
                        run_fn=self._fake_run(recorded),
                    )
                self.assertEqual(rc, 0)
                payload = json.loads(buf.getvalue())
                self.assertEqual(payload["status"], "dry_run")
                self.assertEqual(payload["plan"]["platform"], plat)
                self.assertEqual(payload["plan"]["components"], ["companion", "apk", "ipa"])

                expected_devices_cmd = (
                    ["C:\\Windows\\System32\\wsl.exe", "xtool", "devices", "--no-wait"]
                    if plat == "windows"
                    else ["/usr/local/bin/xtool", "devices", "--no-wait"]
                )
                self.assertIn(expected_devices_cmd, recorded)
                serialized = json.dumps(payload)
                for leak in (
                    "alice@example.com",
                    "Alice Dev",
                    "ABC1234567",
                    "00008110-001234567890ABCD",
                    "0123456789abcdef0123456789abcdef",
                    "super_secret_opaque_tok_98765",
                    "dXNlcjpwYXNzMTIzNA==",
                ):
                    self.assertNotIn(leak, serialized)

                guidance_blob = "\n".join(payload["plan"]["guidance"])
                if plat == "linux":
                    self.assertIn("usbmuxd", guidance_blob)
                elif plat in ("windows", "wsl2"):
                    self.assertIn("usbipd-win", guidance_blob)
                else:
                    self.assertIn("brew install", guidance_blob)

    def test_windows_ipa_converts_path_via_wslpath_and_rejects_dup_sha256(self) -> None:
        recorded: list[list[str]] = []
        which_map = {"wsl.exe": "wsl.exe", "usbipd": "usbipd.exe"}
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = installer.main(
                ["--choice", "3", "--non-interactive", "--json", "--platform", "windows", "--ipa-path", "app.ipa"],
                which_fn=lambda name: which_map.get(name),
                run_fn=self._fake_run(recorded),
            )
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(any(c[:4] == ["wsl.exe", "wslpath", "-a", "-u"] for c in recorded), recorded)
        self.assertIn(["wsl.exe", "xtool", "install", "/mnt/c/Users/dev/app.ipa"], recorded)

        dup_sums = f"{'a'*64}  app.ipa\n{'b'*64}  app.ipa\n"
        with self.assertRaisesRegex(ValueError, "Duplicate SHA256SUMS.txt"):
            installer.parse_sha256sums(dup_sums)

    def test_windows_ipa_without_wsl_fails_cleanly(self) -> None:
        buf = io.StringIO()
        err_buf = io.StringIO()
        with mock.patch("sys.stdout", buf), mock.patch("sys.stderr", err_buf):
            rc = installer.main(
                ["--choice", "3", "--non-interactive", "--json", "--platform", "windows", "--ipa-path", "app.ipa"],
                which_fn=lambda _name: None,
            )
        self.assertEqual(rc, 1)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["status"], "failed")
        self.assertIn("WSL2", payload["error"])

    def test_non_ipa_choice_skips_xtool_probes_and_wires_keystore_env(self) -> None:
        recorded: list[list[str]] = []
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = installer.main(
                [
                    "--choice",
                    "2",
                    "--non-interactive",
                    "--dry-run",
                    "--json",
                    "--platform",
                    "linux",
                    "--build-from-source",
                    "--keystore",
                    "/tmp/my-release.p12",
                ],
                which_fn=lambda name: "/usr/bin/" + name,
                run_fn=self._fake_run(recorded),
            )
        self.assertEqual(rc, 0)
        self.assertEqual(recorded, [])
        payload = json.loads(buf.getvalue())
        apk_step = payload["plan"]["steps"][0]
        self.assertEqual(
            Path(apk_step["env_overrides"]["CHAOSTERM_RELEASE_STORE_FILE"]),
            Path("/tmp/my-release.p12"),
        )

    def test_all_five_menu_choices_and_interactive_prompt(self) -> None:
        expected = {
            "1": ["companion"],
            "2": ["apk"],
            "3": ["ipa"],
            "4": ["companion", "apk"],
            "5": ["companion", "apk", "ipa"],
        }
        for choice, comps in expected.items():
            with self.subTest(choice=choice):
                buf = io.StringIO()
                err_buf = io.StringIO()
                with mock.patch("sys.stdout", buf), mock.patch("sys.stderr", err_buf):
                    rc = installer.main(
                        ["--dry-run", "--json", "--platform", "linux"],
                        input_fn=lambda _prompt: choice,
                        which_fn=lambda _name: None,
                    )
                self.assertEqual(rc, 0)
                payload = json.loads(buf.getvalue())
                self.assertEqual(payload["plan"]["components"], comps)

    def test_non_interactive_without_choice_fails_closed(self) -> None:
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            rc = installer.main(["--non-interactive", "--dry-run", "--platform", "linux"])
        self.assertEqual(rc, 2)
        self.assertIn("--non-interactive requires --choice", err.getvalue())

    def test_sha256_url_allowlist_and_redirect_handler_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.ipa"
            p.write_bytes(b"fake-ipa-bytes")
            good = hashlib.sha256(b"fake-ipa-bytes").hexdigest()
            self.assertEqual(installer.verify_file_sha256(p, good), good)
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                installer.verify_file_sha256(p, "0" * 64)

        self.assertEqual(
            installer.validate_https_download_url("https://github.com/AutomatestHQ/chaos-terminal/releases/latest"),
            "https://github.com/AutomatestHQ/chaos-terminal/releases/latest",
        )
        for bad_url in (
            "http://github.com/AutomatestHQ/chaos-terminal",
            "https://evil.example.com/payload.ipa",
            "https://" + "user:pass" + "@github.com/AutomatestHQ/chaos-terminal",
            "https://github.com:8443/AutomatestHQ/chaos-terminal",
        ):
            with self.assertRaises(ValueError):
                installer.validate_https_download_url(bad_url)

        handler = installer._SafeHttpsRedirectHandler()
        req = urllib.request.Request("https://github.com/AutomatestHQ/chaos-terminal/releases/latest")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.com/hijack.ipa")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://github.com/downgrade.ipa")

    def test_readme_and_agentic_prompt_parity(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        agentic = (REPO_ROOT / "docs" / "setup" / "AGENTIC-SETUP-PROMPT.md").read_text(encoding="utf-8")
        index_md = (REPO_ROOT / "docs" / "INDEX.md").read_text(encoding="utf-8")
        bug_tpl = (REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml").read_text(encoding="utf-8")
        taxonomy = json.loads((REPO_ROOT / ".github" / "issue-taxonomy.json").read_text(encoding="utf-8"))

        self.assertIn("scripts/install_companion_and_mobile.sh", readme)
        self.assertIn("scripts\\install_companion_and_mobile.ps1", readme)
        self.assertIn("scripts/install_and_sign.py", readme)
        self.assertIn("### Deterministic (1-liner)", readme)
        self.assertIn("### Agentic (1-liner)", readme)
        self.assertIn("xtool devices --no-wait", readme)
        self.assertIn("no `Xcode.xip` required", readme)
        self.assertNotIn("UI Preview", readme)
        self.assertIn("-20970", readme)
        self.assertIn("xtool-org/xtool#566", readme)

        self.assertIn("scripts/install_and_sign.py --dry-run", agentic)
        self.assertIn("xtool devices --no-wait", agentic)
        self.assertIn("xtool install", agentic)
        self.assertIn("usbipd-win", agentic)
        self.assertIn("usbmuxd", agentic)
        self.assertIn("android-app/build/standalone/chaosterm-android-release-signed.apk", agentic)
        self.assertIn("[3] Signed iOS IPA", agentic)
        self.assertNotIn("UI Preview", agentic)
        self.assertIn("-20970", agentic)
        self.assertIn("xtool-org/xtool#566", agentic)
        self.assertIn("#418", agentic)
        self.assertIn("#419", agentic)
        self.assertIn("#420", agentic)

        self.assertNotIn("(UI Preview)", index_md)
        self.assertIn('"area:ios"', bug_tpl)
        taxonomy_names = {entry["name"] for entry in taxonomy.get("labels", [])}
        self.assertIn("area:ios", taxonomy_names)

    def test_ios_live_transport_menu_label_stdout_note_and_xtool_20970_guidance(self) -> None:
        self.assertEqual(installer.CHOICE_LABELS["3"], "Signed iOS IPA")
        for choice in ("3", "5"):
            with self.subTest(choice=choice):
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = installer.main(
                        ["--choice", choice, "--non-interactive", "--dry-run", "--platform", "linux"],
                        which_fn=lambda _name: None,
                    )
                self.assertEqual(rc, 0)
                out = buf.getvalue()
                self.assertNotIn("UI Preview", out)
                self.assertIn("TLS 1.3", out)
                self.assertIn("-20970", out)
                self.assertIn("xtool-org/xtool#566", out)

        buf_non_ios = io.StringIO()
        with mock.patch("sys.stdout", buf_non_ios):
            rc = installer.main(
                ["--choice", "4", "--non-interactive", "--dry-run", "--platform", "linux"],
                which_fn=lambda _name: None,
            )
        self.assertEqual(rc, 0)
        self.assertNotIn("UI Preview", buf_non_ios.getvalue())
        self.assertNotIn("xtool-org/xtool#566", buf_non_ios.getvalue())


if __name__ == "__main__":
    unittest.main()
