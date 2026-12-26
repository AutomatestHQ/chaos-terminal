from __future__ import annotations

import pathlib
import sys
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import terminal_micro_motion_and_a11y_gate as gate  # noqa: E402

_FORBIDDEN_SAPPHIRE = "#" + "00" + "5596"


class TerminalMicroMotionAndA11yGateTests(unittest.TestCase):
    def test_frozen_release_constants(self) -> None:
        self.assertEqual(gate.APP_VERSION_NAME, "4.3.5")
        self.assertEqual(gate.APP_VERSION_CODE, 31)
        self.assertEqual(gate.MAX_MTLS_HUD_FRAME_BYTES, 49_152)

    def test_drawer_stagger_clamps_to_160ms_cap_and_zero_scale(self) -> None:
        per_item, total, dur = gate.compile_terminal_drawer_stagger(10, requested_item_stagger_ms=35)
        self.assertLessEqual(per_item, 35)
        self.assertLessEqual(total, 160)
        self.assertGreaterEqual(dur, 90)
        self.assertEqual(gate.compile_terminal_drawer_stagger(1, requested_item_stagger_ms=35), (35, 0, 160))
        self.assertEqual(gate.compile_terminal_drawer_stagger(200, requested_item_stagger_ms=35), (0, 0, 160))
        self.assertEqual(
            gate.compile_terminal_drawer_stagger(10, animator_duration_scale=0.0),
            (0, 0, 80),
        )
        self.assertEqual(gate.compile_terminal_drawer_stagger(4, animator_duration_scale=3.0)[2], 240)

    def test_drawer_stagger_rejects_invalid_inputs(self) -> None:
        for bad_count in (0, -2, True):
            with self.assertRaises(ValueError):
                gate.compile_terminal_drawer_stagger(bad_count)  # type: ignore[arg-type]
        for bad_req in (-1, False):
            with self.assertRaises(ValueError):
                gate.compile_terminal_drawer_stagger(3, requested_item_stagger_ms=bad_req)  # type: ignore[arg-type]
        for bad_scale in (-0.5, float("nan"), float("inf"), 10**400, True):
            with self.assertRaises(ValueError):
                gate.compile_terminal_drawer_stagger(3, animator_duration_scale=bad_scale)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                gate.build_status_key_motion_tokens(animator_duration_scale=bad_scale)  # type: ignore[arg-type]

    def test_clean_drawer_transition_passes(self) -> None:
        spec = gate.TerminalMotionSpec(
            event_kind="drawer_open",
            item_count=5,
            stagger_per_item_ms=30,
            duration_ms=160,
            overshoot_ratio=0.02,
            sigwinch_count_during_transition=0,
            settled_transform=" NONE ",
            animator_duration_scale=1.0,
            hud_payload_bytes=4096,
            palette_hexes=("#0F172A", "#C4162A", "#526378", "#FFFFFF"),
        )
        self.assertEqual(gate.audit_terminal_micro_motion(spec), [])

    def test_sigwinch_overshoot_sapphire_and_frame_cap_detected(self) -> None:
        spec = gate.TerminalMotionSpec(
            event_kind=" ERROR_SHAKE ",
            item_count=8,
            stagger_per_item_ms=40,
            duration_ms=260,
            overshoot_ratio=0.15,
            sigwinch_count_during_transition=2,
            settled_transform="translateX(0px)",
            animator_duration_scale=1.0,
            hud_payload_bytes=52_000,
            palette_hexes=(f"  {_FORBIDDEN_SAPPHIRE.lower()}ff ",),
        )
        findings = gate.audit_terminal_micro_motion(spec)
        for code in (
            "DRAWER_STAGGER_BUDGET_EXCEEDED",
            "ERROR_SHAKE_OVERSHOOT_FORBIDDEN",
            "SIGWINCH_RESIZE_THRASH_DURING_ANIMATION",
            "PERSISTED_TRANSFORM_BREAKS_FIXED_HUD",
            "MTLS_48KIB_FRAME_CAP_EXCEEDED",
            "BANNED_SAPPHIRE_OR_LEGACY_HEX",
        ):
            self.assertIn(code, findings)

    def test_zero_animator_scale_rejects_stagger_overshoot_and_long_duration(self) -> None:
        for stagger, duration, overshoot, expect_bad in (
            (0, 80, 0.0, False),
            (20, 60, 0.0, True),
            (0, 140, 0.0, True),
            (0, 60, 0.05, True),
        ):
            spec = gate.TerminalMotionSpec(
                event_kind="drawer_open",
                item_count=4,
                stagger_per_item_ms=stagger,
                duration_ms=duration,
                overshoot_ratio=overshoot,
                sigwinch_count_during_transition=0,
                settled_transform="none",
                animator_duration_scale=0.0,
                hud_payload_bytes=1024,
                palette_hexes=("#C4162A",),
            )
            findings = gate.audit_terminal_micro_motion(spec)
            if expect_bad:
                self.assertIn("ANDROID_ZERO_DURATION_SCALE_VIOLATION", findings)
            else:
                self.assertEqual(findings, [])

    def test_invalid_spec_numeric_values_fail_closed(self) -> None:
        base = dict(
            event_kind="drawer_open",
            item_count=2,
            stagger_per_item_ms=10,
            duration_ms=80,
            overshoot_ratio=0.0,
            sigwinch_count_during_transition=0,
            settled_transform="none",
            animator_duration_scale=1.0,
            hud_payload_bytes=1024,
            palette_hexes=("#C4162A",),
        )
        for field, bad_val in (
            ("item_count", 0),
            ("stagger_per_item_ms", -1),
            ("duration_ms", -5),
            ("overshoot_ratio", float("nan")),
            ("overshoot_ratio", 10**400),
            ("overshoot_ratio", -0.1),
            ("sigwinch_count_during_transition", -1),
            ("animator_duration_scale", -1.0),
            ("animator_duration_scale", float("inf")),
            ("animator_duration_scale", 10**400),
            ("hud_payload_bytes", -10),
            ("hud_payload_bytes", True),
        ):
            bad = dict(base)
            bad[field] = bad_val
            self.assertEqual(
                gate.audit_terminal_micro_motion(gate.TerminalMotionSpec(**bad)),  # type: ignore[arg-type]
                ["INVALID_MOTION_SPEC_INPUT"],
            )

    def test_status_key_tokens_exclude_sapphire_and_error_overshoot(self) -> None:
        for scale in (1.0, 0.0):
            tokens = gate.build_status_key_motion_tokens(animator_duration_scale=scale)
            self.assertEqual(tokens["error_shake"]["overshoot"], 0.0)
            for entry in tokens.values():
                self.assertNotEqual(entry["hex"].upper(), _FORBIDDEN_SAPPHIRE)
                self.assertEqual(entry["settled_transform"], "none")
                if scale == 0.0:
                    self.assertEqual(entry["property"], "opacity")
                    self.assertLessEqual(entry["duration_ms"], gate.REDUCED_MOTION_MAX_FADE_MS)


if __name__ == "__main__":
    unittest.main()
