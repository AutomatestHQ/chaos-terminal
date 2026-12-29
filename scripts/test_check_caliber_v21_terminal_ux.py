#!/usr/bin/env python3
"""Negative mutation tests for scripts/ci/check_caliber_v21_terminal_ux.py."""
from __future__ import annotations

import pathlib
import shutil
import sys
import tempfile
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
CI_DIR = SCRIPT_DIR / "ci"
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import check_caliber_v21_terminal_ux as gate  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parent


def _copy_fixture(tmp_dir: pathlib.Path) -> pathlib.Path:
    for rel in gate.AUTHORED_FILES:
        src = REPO_ROOT / rel
        dst = tmp_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return tmp_dir


class CheckCaliberV21TerminalUxTests(unittest.TestCase):
    def test_real_repo_passes(self) -> None:
        self.assertEqual(gate.validate(REPO_ROOT), [])

    def test_missing_or_commented_android_factory_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_fixture(pathlib.Path(tmp))
            comp = root / gate.ANDROID_COMPONENTS
            comp.write_text(
                comp.read_text(encoding="utf-8").replace(
                    "public static LinearLayout createSquircleBadge(",
                    "// public static LinearLayout createSquircleBadge(",
                    1,
                ),
                encoding="utf-8",
            )
            errs = gate.validate(root)
            self.assertTrue(any("createSquircleBadge" in e for e in errs), errs)

    def test_missing_swift_hicks_call_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_fixture(pathlib.Path(tmp))
            swift = root / gate.APPLE_SWIFT
            txt = swift.read_text(encoding="utf-8").replace(
                "CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(",
                "// stripped ",
            )
            swift.write_text(txt, encoding="utf-8")
            errs = gate.validate(root)
            self.assertTrue(any("requireSinglePrimaryCta()" in e for e in errs), errs)

    def test_expanded_banned_hex_and_em_dash_fail(self) -> None:
        bad_cyan = "#" + "06" + "B6D4"
        bad_wash = "0xFF" + "F2" + "F7FC"
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_fixture(pathlib.Path(tmp))
            uikit = root / gate.ANDROID_UI_KIT
            uikit.write_text(
                uikit.read_text(encoding="utf-8") + f"\nString x = \"{bad_cyan} {bad_wash} \u2014\";\n",
                encoding="utf-8",
            )
            errs = gate.validate(root)
            self.assertTrue(any("06B6D4" in e for e in errs), errs)
            self.assertTrue(any("F2F7FC" in e for e in errs), errs)
            self.assertTrue(any("U+2014" in e for e in errs), errs)

    def test_hardened_scale_zero_and_blur_regexes_fail(self) -> None:
        samples = (
            "transform: scaleX(0);",
            "transform: scaleY(0.0);",
            "transform: scale(0, 0);",
            "transform: scale3d(0, 1, 1);",
            ".scaleEffect(x: 0, y: 1)",
            "filter: blur(12px);",
            "RenderEffect.createBlurEffect(16f, 16f, Shader.TileMode.CLAMP)",
            "new BlurMaskFilter(10f, BlurMaskFilter.Blur.NORMAL)",
        )
        for sample in samples:
            with self.subTest(sample=sample):
                with tempfile.TemporaryDirectory() as tmp:
                    root = _copy_fixture(pathlib.Path(tmp))
                    motion = root / gate.ANDROID_MOTION
                    motion.write_text(
                        motion.read_text(encoding="utf-8") + f"\nString bad = \"{sample}\";\n",
                        encoding="utf-8",
                    )
                    errs = gate.validate(root)
                    self.assertTrue(
                        any(("zero-scale" in e or "exceeds 8px" in e) for e in errs),
                        f"Expected failure for {sample}, got {errs}",
                    )

    def test_css_hover_scoping(self) -> None:
        guarded = "@media (hover: hover) { .btn:hover { color: red; } }"
        guarded_nested = "@media (hover: hover) and (pointer: fine) {\n  .a:hover { opacity: 0.9; }\n}"
        unguarded = ".btn:hover { color: red; }"
        wrong_media = "@media (max-width: 600px) { .btn:hover { color: red; } }"
        self.assertEqual(gate.find_unguarded_css_hovers(guarded), [])
        self.assertEqual(gate.find_unguarded_css_hovers(guarded_nested), [])
        self.assertEqual(gate.find_unguarded_css_hovers(unguarded), [".btn:hover"])
        self.assertEqual(gate.find_unguarded_css_hovers(wrong_media), [".btn:hover"])

    def test_prod_scan_fails_closed_on_invalid_utf8_and_leaks(self) -> None:
        leak = "dial" + "kit"
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_fixture(pathlib.Path(tmp))
            bad_utf8 = root / "android-app" / "src" / "main" / "bad.json"
            bad_utf8.write_bytes(b"\xff\xfe\x00invalid")
            leak_css = root / "android-app" / "src" / "main" / "bad.css"
            leak_css.write_text(f".x:hover {{ content: '{leak}'; }}\n", encoding="utf-8")
            errs = gate.validate(root)
            self.assertTrue(any("bad.json" in e and "UnicodeDecodeError" in e for e in errs), errs)
            self.assertTrue(any("bad.css" in e and "leak" in e for e in errs), errs)
            self.assertTrue(any("bad.css" in e and "unguarded :hover" in e for e in errs), errs)

    def test_missing_package_swift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_fixture(pathlib.Path(tmp))
            (root / gate.APPLE_PACKAGE).unlink()
            errs = gate.validate(root)
            self.assertTrue(any("Package.swift" in e for e in errs), errs)

    def test_launcher_name_and_manifest_label_drift_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_fixture(pathlib.Path(tmp))
            strings = root / gate.ANDROID_STRINGS
            strings.write_text(
                strings.read_text(encoding="utf-8").replace("Chaos Terminal", "ChaosTerminal", 1),
                encoding="utf-8",
            )
            manifest = root / gate.ANDROID_MANIFEST
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace("@string/app_name", "ChaosTerminal", 1),
                encoding="utf-8",
            )
            errs = gate.validate(root)
            self.assertTrue(any("strings.xml" in e and "Chaos Terminal" in e for e in errs), errs)
            self.assertTrue(any("AndroidManifest.xml" in e and "@string/app_name" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
