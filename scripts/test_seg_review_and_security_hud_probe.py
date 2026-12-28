# SPDX-License-Identifier: Apache-2.0
"""Unit tests for ChaosTerminal Wave SEG mobile HUD seqlock probe."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from seg_review_and_security_hud_probe import (  # noqa: E402
    BANNED_HEX_TOKENS,
    CALIBER_HUD_PALETTE,
    MobileHudProjection,
    SeqlockProbeError,
    project_mobile_hud,
    read_seqlock_status_json,
    validate_viewer_bind,
)


class SegMobileHudProbeTests(unittest.TestCase):
    def test_caliber_palette_excludes_banned_legacy_hex(self) -> None:
        self.assertEqual(len(BANNED_HEX_TOKENS), 4)
        for swatch in CALIBER_HUD_PALETTE.values():
            for val in swatch.values():
                self.assertNotIn(val.upper(), BANNED_HEX_TOKENS)
        bare_re = "|".join(re.escape(token.lstrip("#")) for token in sorted(BANNED_HEX_TOKENS))
        for filename in ("seg_review_and_security_hud_probe.py", "test_seg_review_and_security_hud_probe.py"):
            src = (_SCRIPTS_DIR / filename).read_text(encoding="utf-8")
            self.assertIsNone(re.search(bare_re, src, re.IGNORECASE), filename)

    @unittest.skipIf(os.name == "nt", "POSIX 0600 mode check skipped on Windows")
    def test_rejects_non_0600_status_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            path.write_text(json.dumps({"seq_start": 2, "seq_end": 2}), encoding="utf-8")
            os.chmod(path, 0o400)
            with self.assertRaisesRegex(SeqlockProbeError, "PERMISSIONS_NOT_0600"):
                read_seqlock_status_json(path)

    def test_reads_valid_0600_seqlock_and_projects_green(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            payload = {
                "seq_start": 4,
                "seq_end": 4,
                "egm_review": {"stage": "READY", "blocker_count": 0, "major_count": 0},
                "strix_sarif": {
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "viewer_url": "http://127.0.0.1:43110/?token=secret_never_leaked",
                },
                "agent_reach_channels": [
                    {"channel": "web", "status": "OK"},
                    {"channel": "github", "status": "OK"},
                ],
            }
            path.write_text(json.dumps(payload), encoding="utf-8")
            os.chmod(path, 0o600)
            loaded = read_seqlock_status_json(path)
            hud = project_mobile_hud(loaded, device_alias="phone")
            self.assertEqual(hud.color_key, "GREEN")
            self.assertTrue(hud.viewer_safe)
            self.assertFalse(hud.sigwinch_emitted)
            self.assertNotIn("secret_never_leaked", repr(hud))
            self.assertLessEqual(len(hud.badge_text), 48)

    def test_lan_viewer_bind_0_0_0_0_trips_red_cyber_garnet(self) -> None:
        hud = project_mobile_hud(
            {
                "egm_review": {"stage": "READY", "blocker_count": 0},
                "strix_sarif": {
                    "critical": 0,
                    "high": 0,
                    "viewer_url": "http://0.0.0.0:43110/?token=leak",
                },
            },
            device_alias="phone",
        )
        self.assertEqual(hud.color_key, "RED")
        self.assertEqual(hud.light_hex, "#C4162A")
        self.assertFalse(hud.viewer_safe)
        self.assertIn("VIEWER_BIND_UNSAFE", hud.alert_codes)
        self.assertNotIn("leak", repr(hud))

    def test_stage6_comprehension_and_platform_blocked_project_amber(self) -> None:
        hud = project_mobile_hud(
            {
                "egm_review": {
                    "stage": "STAGE6_COMPREHENSION",
                    "blocker_count": 0,
                    "major_count": 1,
                },
                "strix_sarif": {"critical": 0, "high": 0, "medium": 0},
                "agent_reach_channels": [
                    {"channel": "web", "status": "OK"},
                    {"channel": "reddit", "status": "PLATFORM_BLOCKED"},
                ],
            },
            device_alias="phone",
        )
        self.assertEqual(hud.color_key, "AMBER")
        self.assertIn("CH_PLATFORM_BLOCKED", hud.alert_codes)
        self.assertIn("S6:Comprehend", hud.badge_text)

        ready_amber = project_mobile_hud(
            {
                "egm_review": {"stage": "READY", "blocker_count": 0, "major_count": 1},
                "agent_reach_channels": [{"channel": "web", "status": "PLATFORM_BLOCKED"}],
            }
        )
        self.assertEqual(ready_amber.color_key, "AMBER")
        self.assertNotIn("OK", ready_amber.badge_text)
        self.assertIn("Ready B:0 H:0 Ch:0/1", ready_amber.badge_text)

    def test_rejects_deprecated_handset_model_alias(self) -> None:
        for bad in ("p25", "P25", "p25-ultra", "p25ultra", "p25plus", "phonep25", "phone\n", "ſ99", "a" * 33):
            with self.assertRaises(ValueError, msg=bad):
                project_mobile_hud({}, device_alias=bad)
        with self.assertRaises(ValueError):
            MobileHudProjection("phone", "GREEN", "#15803D", "#22C55E", "ok", (), True, "0/0", True)

    def test_seqlock_rejects_odd_missing_corrupt_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, body, pattern in (
                ("odd.json", json.dumps({"seq_start": 3, "seq_end": 3}), "ODD_OR_MISMATCHED_SEQ"),
                ("mismatch.json", json.dumps({"seq_start": 2, "seq_end": 4}), "ODD_OR_MISMATCHED_SEQ"),
                ("boolseq.json", json.dumps({"seq_start": True, "seq_end": True}), "ODD_OR_MISMATCHED_SEQ"),
                ("missing_seq.json", json.dumps({"egm_review": {}}), "ODD_OR_MISMATCHED_SEQ"),
                ("arr.json", json.dumps([1, 2, 3]), "ROOT_NOT_OBJECT"),
                ("dup.json", '{"seq_start":2,"seq_start":2,"seq_end":2}', "duplicate JSON key"),
                ("nan.json", '{"seq_start":2,"seq_end":2,"x":NaN}', "non-finite"),
                ("big.json", "x" * 65_537, "PAYLOAD_TOO_LARGE"),
                ("bad.json", "{not-json", "JSON_TEAR_RETRY"),
            ):
                p = root / name
                p.write_text(body, encoding="utf-8")
                os.chmod(p, 0o600)
                with self.assertRaisesRegex(SeqlockProbeError, pattern):
                    read_seqlock_status_json(p)

            nonexistent = root / "secret_dir_name_missing.json"
            with self.assertRaises(SeqlockProbeError) as ctx:
                read_seqlock_status_json(nonexistent)
            self.assertEqual(str(ctx.exception), "OPEN_FAILED")
            self.assertNotIn("secret_dir_name_missing", str(ctx.exception))

            exact = root / "exact.json"
            prefix = '{"seq_start":2,"seq_end":2,"pad":"'
            suffix = '"}'
            exact.write_text(prefix + ("a" * (65_536 - len(prefix) - len(suffix))) + suffix, encoding="utf-8")
            os.chmod(exact, 0o600)
            self.assertEqual(read_seqlock_status_json(exact)["seq_start"], 2)

            # Torn double-read across identical seq or inode swap fails within 5 loads.
            seq_a = (json.dumps({"seq_start": 2, "seq_end": 2, "a": 1}).encode("utf-8"), (1, 1))
            seq_b = (json.dumps({"seq_start": 2, "seq_end": 2, "a": 2}).encode("utf-8"), (1, 1))
            with mock.patch(
                "seg_review_and_security_hud_probe._io.read_regular_with_ident",
                side_effect=[seq_a, seq_b, seq_a, seq_b, seq_a],
            ) as m_read:
                with self.assertRaisesRegex(SeqlockProbeError, "SEQLOCK_TORN_DOUBLE_READ"):
                    read_seqlock_status_json(exact)
                self.assertEqual(m_read.call_count, 5)

            swap_1 = (json.dumps({"seq_start": 2, "seq_end": 2}).encode("utf-8"), (1, 1))
            swap_2 = (json.dumps({"seq_start": 2, "seq_end": 2}).encode("utf-8"), (1, 2))
            with mock.patch(
                "seg_review_and_security_hud_probe._io.read_regular_with_ident",
                side_effect=[swap_1, swap_2, swap_1, swap_2, swap_1],
            ):
                with self.assertRaisesRegex(SeqlockProbeError, "SEQLOCK_TORN_DOUBLE_READ"):
                    read_seqlock_status_json(exact)

    @unittest.skipIf(os.name == "nt", "POSIX symlink/hardlink checks run on POSIX hosts")
    def test_seqlock_rejects_symlink_and_hardlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real.json"
            real.write_text(json.dumps({"seq_start": 2, "seq_end": 2}), encoding="utf-8")
            os.chmod(real, 0o600)

            link = root / "link.json"
            try:
                os.symlink(real, link)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"symlinks unavailable: {exc}")
            with self.assertRaisesRegex(SeqlockProbeError, "SYMLINK_REFUSED"):
                read_seqlock_status_json(link)

            hard = root / "hard.json"
            try:
                os.link(real, hard)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"hardlinks unavailable: {exc}")
            with self.assertRaisesRegex(SeqlockProbeError, "HARDLINK_REFUSED"):
                read_seqlock_status_json(hard)

    def test_fails_closed_on_unknown_stage_channel_bad_metrics_and_viewer_tricks(self) -> None:
        unknown_stage = project_mobile_hud(
            {
                "egm_review": {"stage": "FAILED"},
                "agent_reach_channels": [{"channel": "web", "status": "OK"}],
            }
        )
        self.assertEqual(unknown_stage.color_key, "RED")
        self.assertIn("INVALID_HUD_METRICS", unknown_stage.alert_codes)

        null_metric = project_mobile_hud(
            {"egm_review": {"stage": "READY", "blocker_count": None}}
        )
        self.assertEqual(null_metric.color_key, "RED")
        self.assertIn("INVALID_HUD_METRICS", null_metric.alert_codes)

        idle_ok = project_mobile_hud(
            {"agent_reach_channels": [{"channel": "web", "status": "OK"}]}
        )
        self.assertEqual(idle_ok.color_key, "SLATE")

        unknown_ch = project_mobile_hud(
            {
                "egm_review": {"stage": "READY"},
                "agent_reach_channels": [{"channel": "x", "status": "SECRET_ERR_TOKEN"}],
            }
        )
        self.assertEqual(unknown_ch.color_key, "AMBER")
        self.assertIn("CH_UNKNOWN", unknown_ch.alert_codes)
        self.assertNotIn("SECRET_ERR_TOKEN", repr(unknown_ch))

        bad_metrics = project_mobile_hud(
            {"egm_review": {"stage": "READY", "blocker_count": True}}
        )
        self.assertEqual(bad_metrics.color_key, "RED")
        self.assertIn("INVALID_HUD_METRICS", bad_metrics.alert_codes)

        huge_counts = project_mobile_hud(
            {"strix_sarif": {"critical": 10**20, "high": 5}}
        )
        self.assertEqual(huge_counts.color_key, "RED")
        self.assertIn("H:999+", huge_counts.badge_text)
        self.assertLessEqual(len(huge_counts.badge_text), 48)

        self.assertEqual(validate_viewer_bind("http://[::1]:43110/"), (True, None))
        self.assertEqual(validate_viewer_bind("http://localhost:43110/"), (True, None))
        self.assertEqual(validate_viewer_bind(False), (False, "VIEWER_BIND_UNSAFE"))  # type: ignore[arg-type]
        for bad_url in (
            "http://user:pw@127.0.0.1:43110/",
            "http://[127.0.0.1]:43110/",
            "http://[::]:43110/",
            "http://127.0.0.1:/",
            "http://127.0.0.1:0/",
            "http://127.0.0.1:99999/",
            " http://127.0.0.1:43110/",
            "ftp://127.0.0.1:21/",
            "javascript:alert(1)",
            "http://localhost.evil.com/",
            "http://127.0.0.1\\@evil.com/",
        ):
            self.assertEqual(validate_viewer_bind(bad_url), (False, "VIEWER_BIND_UNSAFE"), bad_url)


if __name__ == "__main__":
    unittest.main()
