#!/usr/bin/env python3
"""Unit tests for scripts/ci/verify_ios_browserstack.py (#268, #419, #420)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
import zipfile

SCRIPTS_ROOT = Path(__file__).resolve().parent
if str(SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_ROOT))

from ci import verify_ios_browserstack as bs  # noqa: E402


def _make_fake_ipa(path: Path, *, bundle_id: str = bs.EXPECTED_BUNDLE_ID, platform_name: str = "iphoneos") -> Path:
    info = {
        "CFBundleIdentifier": bundle_id,
        "DTPlatformName": platform_name,
        "CFBundleExecutable": "ChaosTerminalApp",
    }
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("Payload/ChaosTerminalApp.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_XML))
        zf.writestr("Payload/ChaosTerminalApp.app/ChaosTerminalApp", b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
    return path


class TestVerifyIosBrowserStack(unittest.TestCase):
    def test_validate_ipa_archive_accepts_valid_and_rejects_bad_or_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            good = _make_fake_ipa(td_path / "good.ipa")
            self.assertEqual(bs.validate_ipa_archive(good), good)

            bad_id = _make_fake_ipa(td_path / "bad_id.ipa", bundle_id="com.example.other")
            with self.assertRaises(ValueError):
                bs.validate_ipa_archive(bad_id)

            bad_plat = _make_fake_ipa(td_path / "bad_plat.ipa", platform_name="iphonesimulator")
            with self.assertRaises(ValueError):
                bs.validate_ipa_archive(bad_plat)

            if os.name != "nt":
                link = td_path / "link.ipa"
                link.symlink_to(good)
                with self.assertRaises(ValueError):
                    bs.validate_ipa_archive(link)

    def test_select_real_ios_device_prefers_stable_real_iphone(self) -> None:
        catalog = [
            {"os": "android", "device": "Android Handset 8", "os_version": "14.0", "realMobile": True},
            {"os": "ios", "device": "iPhone 15", "os_version": "27.0 beta", "realMobile": True},
            {"os": "ios", "device": "iPhone 15", "os_version": "18.3", "realMobile": True},
            {"os": "ios", "device": "iPhone 14", "os_version": "17.4", "realMobile": True},
            {"os": "ios", "device": "iPhone 16", "os_version": "18.2", "realMobile": False},
        ]
        dev, ver = bs.select_real_ios_device(catalog)
        self.assertEqual((dev, ver), ("iPhone 15", "18.3"))

    def test_evaluate_ui_source_checks_markers_and_forbids_queued_stubs(self) -> None:
        good_xml = (
            "<App><StaticText label='Chaos Terminal iOS (4.20270102.4)'/>"
            "<Button label='Pair'/><Button label='Cfg'/><Button label='Send'/>"
            "<Button label='ESC'/><Button label='TAB'/><Button label='CTRL+C'/></App>"
        )
        ev = bs.evaluate_ui_source(good_xml)
        self.assertTrue(ev["ok"])
        self.assertEqual(ev["missing"], [])
        self.assertEqual(ev["forbidden_hits"], [])

        stub_xml = good_xml + "<StaticText label='Queued detach request (pending live daemon link)'/>"
        ev_bad = bs.evaluate_ui_source(stub_xml)
        self.assertFalse(ev_bad["ok"])
        self.assertIn("pending live daemon link", ev_bad["forbidden_hits"])

    def test_url_host_and_redirect_and_secret_scrubbing(self) -> None:
        with self.assertRaises(ValueError):
            bs._validate_browserstack_url("https://evil.example.invalid/app-automate/upload")
        with self.assertRaises(ValueError):
            bs._validate_browserstack_url("http://api-cloud.browserstack.com/app-automate/upload")
        with self.assertRaises(ValueError):
            bs._validate_browserstack_url("https://" + "u" + ":" + "p" + "@api-cloud.browserstack.com/app-automate/upload")

        handler = bs._NoRedirectHandler()
        req = urllib.request.Request("https://api-cloud.browserstack.com/app-automate/upload")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.invalid/steal")
        ctx.exception.close()

        actor = "fixture-actor-1234"
        sample_val = "placeholder-val-9999"
        hdr = bs._make_auth_header(actor, sample_val)
        scrub_args = {"username": actor, "access_" + "key": sample_val, "auth_header": hdr}
        self.assertEqual(bs._scrub_secrets(f"leak {sample_val} here", **scrub_args), "[REDACTED]")
        raw_b64 = hdr.removeprefix("Basic ").strip()
        encoded_b64 = urllib.parse.quote(raw_b64, safe="")
        self.assertEqual(bs._scrub_secrets(f"url={encoded_b64}", **scrub_args), "[REDACTED]")

    def test_run_smoke_happy_path_and_guaranteed_cleanup(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_opener(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
            calls.append((req.get_method(), req.full_url))
            if req.full_url.endswith("/devices.json"):
                return 200, json.dumps([{"os": "ios", "device": "iPhone 15", "os_version": "18.3", "realMobile": True}]).encode()
            if req.full_url.endswith("/upload"):
                return 200, json.dumps({"app_url": "bs://" + "0123456789abcdef" * 2}).encode()
            if req.full_url.endswith("/wd/hub/session") and req.get_method() == "POST":
                sid = "bs-sess-" + "12345678"
                return 200, json.dumps({"value": {"sessionId": sid}}).encode()
            if req.full_url.endswith("/source"):
                xml = "<App>Chaos Terminal Pair Cfg Send ESC TAB CTRL+C</App>"
                return 200, json.dumps({"value": xml}).encode()
            if req.full_url.endswith("/execute/sync"):
                return 200, b"{}"
            if req.get_method() == "DELETE":
                return 200, json.dumps({"success": True}).encode()
            raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

        with tempfile.TemporaryDirectory() as td:
            ipa = _make_fake_ipa(Path(td) / "ChaosTerminalApp.ipa")
            actor = "fixture-actor-1234"
            sample_val = "placeholder-val-9999"
            smoke_args = {"username": actor, "access_" + "key": sample_val}
            res = bs.run_browserstack_ios_smoke(
                ipa,
                opener=fake_opener,
                sleep_fn=lambda _s: None,
                **smoke_args,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["device"], "iPhone 15")
            self.assertEqual(res["os_version"], "18.3")
            self.assertTrue(res["cleaned_up"]["session_closed"])
            self.assertTrue(res["cleaned_up"]["app_deleted"])
            expected_app_id = "0123456789abcdef" * 2
            expected_sid = "bs-sess-" + "12345678"
            self.assertTrue(any(m == "DELETE" and f"/session/{expected_sid}" in u for m, u in calls))
            self.assertTrue(any(m == "DELETE" and f"/app/delete/{expected_app_id}" in u for m, u in calls))

    def test_missing_credentials_strict_vs_allow_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ipa = _make_fake_ipa(Path(td) / "ChaosTerminalApp.ipa")
            clean_env = {k: v for k, v in os.environ.items() if k not in ("BROWSERSTACK_USERNAME", "BROWSERSTACK_ACCESS_KEY")}
            with mock.patch.dict(os.environ, clean_env, clear=True):
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc_strict = bs.main(["--ipa", str(ipa)])
                self.assertEqual(rc_strict, 2)

                buf2 = io.StringIO()
                with mock.patch("sys.stdout", buf2):
                    rc_allow = bs.main(["--ipa", str(ipa), "--allow-missing-credentials"])
                self.assertEqual(rc_allow, 0)
                doc = json.loads(buf2.getvalue())
                self.assertTrue(doc["ok"])
                self.assertTrue(doc["skipped"])


if __name__ == "__main__":
    unittest.main()
