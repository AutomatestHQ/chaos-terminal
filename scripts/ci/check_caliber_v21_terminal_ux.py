#!/usr/bin/env python3
"""Deterministic CI gate for Caliber Design System v2.1 (caliber-v1) Terminal UX (#305)."""
from __future__ import annotations

import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

ANDROID_MOTION = pathlib.PurePosixPath(
    "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberTerminalMotion.java"
)
ANDROID_COMPONENTS = pathlib.PurePosixPath(
    "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberTerminalComponents.java"
)
ANDROID_UI_KIT = pathlib.PurePosixPath(
    "android-app/src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java"
)
APPLE_SWIFT = pathlib.PurePosixPath(
    "apple-client/CaliberTerminalKit/Sources/CaliberTerminalMotionAndComponents.swift"
)
CORE_TEST = pathlib.PurePosixPath(
    "protocol-core/src/test/java/io/shafthq/chaosterm/core/CaliberV21TerminalUxTest.java"
)

AUTHORED_FILES: tuple[pathlib.PurePosixPath, ...] = (
    ANDROID_MOTION,
    ANDROID_COMPONENTS,
    APPLE_SWIFT,
    CORE_TEST,
)

REQUIRED_MOTION_LAWS: tuple[str, ...] = (
    "ConfirmPulse",
    "SharedElementMorph",
    "OpticalIconSwap",
    "RubberBandBoundary",
    "MaskedDirectionalReveal",
    "StagedFocusScrim",
    "FrequencyZeroGate",
    "FittsHitTargetGuard",
    "HicksProgressiveDisclosure",
    "DohertyFlowBudget",
)

REQUIRED_COMPONENTS: tuple[str, ...] = (
    "CaliberSquircleBadge",
    "CaliberActionButton",
    "CaliberCalmPill",
    "CaliberCardSurface",
    "CaliberSharedModalSheet",
    "CaliberSegmentedSwitch",
    "CaliberStatusIndicator",
    "CaliberDisclosurePanel",
    "CaliberToastBanner",
    "CaliberSearchCommandBar",
    "CaliberMetricTile",
    "CaliberEmptyErrorState",
)

REQUIRED_STATES_ANDROID: tuple[str, ...] = (
    "default",
    "hover",
    "focus_visible",
    "active",
    "disabled",
    "loading",
    "empty",
    "error",
)

REQUIRED_STATES_SWIFT: tuple[str, ...] = (
    "default",
    "hover",
    "focusVisible",
    "active",
    "disabled",
    "loading",
    "empty",
    "error",
)

REQUIRED_HEX_TOKENS: tuple[str, ...] = (
    "FFFFFF",
    "F8FAFC",
    "F1F5F9",
    "0F172A",
    "162033",
    "1E293B",
    "64748B",
    "C4162A",
    "E11D48",
)

# Constructed dynamically so this gate script never self-matches banned tokens.
BANNED_HEX_CODES: tuple[str, ...] = (
    "F2" + "F7FC",
    "FFB" + "547",
    "0B1" + "220",
    "00" + "5596",
)
BANNED_LEAK_TOKENS: tuple[str, ...] = (
    "dial" + "kit",
    "__caliber_" + "tuner__",
    "impeccable" + ".style",
)
EM_DASH = "\u2014"

SCALE_ZERO_RE = re.compile(
    r"(?:\bscale\s*\(\s*0(?:\.0+)?\s*\)|\bscaleEffect\s*\(\s*0(?:\.0+)?\s*\)|\bsetScale[XY]\s*\(\s*0(?:\.0+)?f?\s*\))",
    re.IGNORECASE,
)
BARE_100VH_RE = re.compile(r"\b100vh\b", re.IGNORECASE)
UNGUARDED_HOVER_RE = re.compile(r"(?<!\))(?::hover)\s*\{")
BLUR_CALL_RE = re.compile(r"\bblur\s*\(\s*(?:radius\s*:\s*)?(\d+(?:\.\d+)?)\s*(?:px)?\s*\)", re.IGNORECASE)


def _check_banned_tokens(text: str, rel: str, errors: list[str], *, check_em_dash: bool) -> None:
    upper = text.upper()
    for code in BANNED_HEX_CODES:
        if f"#{code}" in upper or f"0XFF{code}" in upper or f"0X{code}" in upper:
            errors.append(f"{rel}: forbidden legacy/sapphire hex {code}")
    lower = text.lower()
    for leak in BANNED_LEAK_TOKENS:
        if leak in lower:
            errors.append(f"{rel}: leaked dev/external endpoint token detected")
    if SCALE_ZERO_RE.search(text):
        errors.append(f"{rel}: forbidden zero-scale pop animation detected")
    if BARE_100VH_RE.search(text):
        errors.append(f"{rel}: forbidden bare 100vh mobile container detected")
    if check_em_dash and EM_DASH in text:
        errors.append(f"{rel}: forbidden U+2014 em-dash detected")
    for m_blur in BLUR_CALL_RE.finditer(text):
        if float(m_blur.group(1)) > 8.0:
            errors.append(f"{rel}: blur radius {m_blur.group(1)} exceeds 8px ceiling")


def _scan_prod_leaks(repo_root: pathlib.Path, errors: list[str]) -> None:
    prod_roots = (
        repo_root / "android-app" / "src" / "main",
        repo_root / "apple-client",
        repo_root / "protocol-core" / "src" / "main",
        repo_root / "chaos-server" / "src" / "main",
    )
    text_exts = {".java", ".kt", ".swift", ".xml", ".css", ".js", ".ts", ".html", ".json"}
    for root in prod_roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in text_exts:
                continue
            rel = path.relative_to(repo_root).as_posix()
            try:
                txt = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            lower = txt.lower()
            for leak in BANNED_LEAK_TOKENS:
                if leak in lower:
                    errors.append(f"{rel}: production bundle leak token detected")
            if path.suffix.lower() == ".css" and UNGUARDED_HOVER_RE.search(txt):
                errors.append(f"{rel}: unguarded :hover CSS rule detected")


def validate(repo_root: pathlib.Path) -> list[str]:
    errors: list[str] = []

    for rel_p in AUTHORED_FILES:
        abs_p = repo_root / rel_p
        if not abs_p.is_file():
            errors.append(f"Missing required Caliber v2.1 file: {rel_p.as_posix()}")

    if errors:
        return errors

    motion_txt = (repo_root / ANDROID_MOTION).read_text(encoding="utf-8")
    comp_txt = (repo_root / ANDROID_COMPONENTS).read_text(encoding="utf-8")
    swift_txt = (repo_root / APPLE_SWIFT).read_text(encoding="utf-8")
    test_txt = (repo_root / CORE_TEST).read_text(encoding="utf-8")
    uikit_txt = (repo_root / ANDROID_UI_KIT).read_text(encoding="utf-8")

    _check_banned_tokens(motion_txt, ANDROID_MOTION.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(comp_txt, ANDROID_COMPONENTS.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(swift_txt, APPLE_SWIFT.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(test_txt, CORE_TEST.as_posix(), errors, check_em_dash=True)

    # 10 motion/UX laws in Android and Apple
    for law in REQUIRED_MOTION_LAWS:
        if law not in motion_txt:
            errors.append(f"{ANDROID_MOTION.as_posix()}: missing motion/UX law {law}")
        if law not in swift_txt:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing motion/UX law {law}")

    # Key timing/physics/budget invariants
    for marker in ("220L", "320L", "180L", "0.92f", "0.55d", "ANDROID_MIN_DP = 48", "IOS_MIN_PT = 44", "PRIMARY_CTA_MAX = 1", "MAX_ACK_MS = 100L", "MAX_SETTLE_MS = 380L", "SIGWINCH_COUNT = 0", "MAX_BLUR_PX = 8.0f", "HIGH_FREQ_DURATION_MS = 0L", "ANIMATOR_DURATION_SCALE"):
        if marker not in motion_txt:
            errors.append(f"{ANDROID_MOTION.as_posix()}: missing invariant {marker}")

    for marker in ("durationMs = 220", "durationMs = 320", "durationMs = 180", "scaleFrom: Double = 0.92", "resistanceC: Double = 0.55", "iosMinPt: Double = 44.0", "primaryCtaMax = 1", "maxAckMs = 100", "maxSettleMs = 380", "sigwinchCount = 0", "maxBlurPx: Double = 8.0", "highFrequencyDurationMs = 0", "isReduceMotionEnabled", "accessibilityReduceMotion"):
        if marker not in swift_txt:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing invariant {marker}")

    # 12 CaliberKit components & 8 states in Android and Apple
    for comp in REQUIRED_COMPONENTS:
        if f'"{comp}"' not in comp_txt:
            errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing component {comp}")
        if comp not in swift_txt:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing component {comp}")

    for st in REQUIRED_STATES_ANDROID:
        if f'"{st}"' not in comp_txt:
            errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing state {st}")

    for st in REQUIRED_STATES_SWIFT:
        if f"case `{st}`" not in swift_txt and f"case {st}" not in swift_txt:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing state {st}")

    # Caliber v2.1 palette, calm pill prefix & tabular/slashed-zero typography
    comp_upper = comp_txt.upper()
    swift_upper = swift_txt.upper()
    for code in REQUIRED_HEX_TOKENS:
        if f"0XFF{code}" not in comp_upper:
            errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing Caliber v2.1 token 0xFF{code}")
        if f"0X{code}" not in swift_upper and f"#{code}" not in swift_upper:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing Caliber v2.1 token #{code}")

    if "\\u25CF " not in comp_txt:
        errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing calm pill dot prefix")
    if "tnum, zero" not in comp_txt:
        errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing tabular-nums slashed-zero feature setting")
    if "\\u{25CF} " not in swift_txt:
        errors.append(f"{APPLE_SWIFT.as_posix()}: missing calm pill dot prefix")
    if "tabular-nums slashed-zero" not in swift_txt or ".monospacedDigit()" not in swift_txt:
        errors.append(f"{APPLE_SWIFT.as_posix()}: missing tabular-nums slashed-zero typography contract")

    # TerminalUiKit wiring check
    for sym in ("CaliberTerminalMotion", "CaliberTerminalComponents"):
        if sym not in uikit_txt:
            errors.append(f"{ANDROID_UI_KIT.as_posix()}: missing helper wiring for {sym}")

    # Production bundle leak & unguarded :hover check
    _scan_prod_leaks(repo_root, errors)
    return errors


def main() -> int:
    errors = validate(REPO_ROOT)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        print(f"Caliber v2.1 Terminal UX gate failed with {len(errors)} violation(s).", file=sys.stderr)
        return 1
    print(
        "OK: Caliber v2.1 Terminal UX gate passed "
        "(10 motion laws, 12 components x 8 states, 0ms PTY gate, 0 banned tokens/leaks)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
