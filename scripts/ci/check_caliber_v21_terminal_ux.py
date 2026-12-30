#!/usr/bin/env python3
"""Deterministic CI gate for Caliber Design System v2.1 (caliber-v1) Terminal UX (#305)."""
from __future__ import annotations

import pathlib
import re
import sys
import xml.etree.ElementTree as ET

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

ANDROID_MOTION = pathlib.PurePosixPath(
    "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberTerminalMotion.java"
)
ANDROID_COMPONENTS = pathlib.PurePosixPath(
    "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberTerminalComponents.java"
)
ANDROID_ASYNC_ACTION = pathlib.PurePosixPath(
    "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberAsyncAction.java"
)
ANDROID_PULL_TO_REFRESH = pathlib.PurePosixPath(
    "android-app/src/main/java/io/shafthq/chaosterm/android/caliber/CaliberPullToRefreshLayout.java"
)
ANDROID_UI_KIT = pathlib.PurePosixPath(
    "android-app/src/main/java/io/shafthq/chaosterm/android/TerminalUiKit.java"
)
ANDROID_BEHAVIOR_TEST = pathlib.PurePosixPath(
    "android-app/src/test/java/io/shafthq/chaosterm/android/CaliberV21TerminalBehaviorTest.java"
)
ANDROID_STRINGS = pathlib.PurePosixPath("android-app/src/main/res/values/strings.xml")
ANDROID_MANIFEST = pathlib.PurePosixPath("android-app/src/main/AndroidManifest.xml")
APPLE_PACKAGE = pathlib.PurePosixPath("apple-client/CaliberTerminalKit/Package.swift")
APPLE_SWIFT = pathlib.PurePosixPath(
    "apple-client/CaliberTerminalKit/Sources/CaliberTerminalMotionAndComponents.swift"
)
APPLE_SWIFT_TEST = pathlib.PurePosixPath(
    "apple-client/CaliberTerminalKit/Tests/CaliberTerminalKitTests/CaliberTerminalKitTests.swift"
)
CORE_TEST = pathlib.PurePosixPath(
    "protocol-core/src/test/java/io/shafthq/chaosterm/core/CaliberV21TerminalUxTest.java"
)

AUTHORED_FILES: tuple[pathlib.PurePosixPath, ...] = (
    ANDROID_MOTION,
    ANDROID_COMPONENTS,
    ANDROID_ASYNC_ACTION,
    ANDROID_PULL_TO_REFRESH,
    ANDROID_UI_KIT,
    ANDROID_BEHAVIOR_TEST,
    ANDROID_STRINGS,
    ANDROID_MANIFEST,
    APPLE_PACKAGE,
    APPLE_SWIFT,
    APPLE_SWIFT_TEST,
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

REQUIRED_ANDROID_FACTORIES: tuple[str, ...] = (
    "createSquircleBadge",
    "createActionButton",
    "createCalmPill",
    "createCardSurface",
    "createSharedModalSheet",
    "createSegmentedSwitch",
    "createStatusIndicator",
    "createDisclosurePanel",
    "createToastBanner",
    "createSearchCommandBar",
    "createMetricTile",
    "createEmptyErrorState",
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
    "F87171",
    "15803D",
    "22C55E",
    "B45309",
    "F59E0B",
)

# Constructed dynamically so this gate script never self-matches banned tokens.
BANNED_HEX_CODES: tuple[str, ...] = (
    "06" + "080D", "10" + "141C", "16" + "1C28", "F2" + "F7FF", "FF" + "3B4D",
    "2F" + "7DFF", "61" + "D4FF", "1B" + "5FD6", "0A" + "6FBF", "00" + "60A8",
    "00" + "6EC0", "01" + "62AB", "00" + "E5FF", "47" + "4747", "48" + "4848",
    "08" + "3344", "06" + "B6D4", "0B" + "1220", "07" + "111F", "10" + "2A31",
    "00" + "263F", "AF" + "0505", "FF" + "B547", "FF" + "C46B", "7F" + "D8C4",
    "4C" + "C2FF", "8C" + "C8FF", "7C" + "C4FA", "F5" + "FDFF", "DF" + "F5F4",
    "0E" + "A5E9", "14" + "B8A6", "00" + "5596", "F2" + "F7FC",
)
BANNED_LEAK_TOKENS: tuple[str, ...] = (
    "dial" + "kit",
    "__caliber_" + "tuner__",
    "impeccable" + ".style",
)
EM_DASH = "\u2014"

SCALE_ZERO_RE = re.compile(
    r"(?:"
    r"\bscale[XY]?\s*\(\s*0(?:\.0+)?\b"
    r"|\bscale3d\s*\(\s*0(?:\.0+)?\b"
    r"|\bscaleEffect\s*\(\s*(?:[xy]\s*:\s*)?0(?:\.0+)?\b"
    r"|\bsetScale[XY]\s*\(\s*0(?:\.0+)?f?\s*\)"
    r")",
    re.IGNORECASE,
)
BARE_100VH_RE = re.compile(r"\b100vh\b", re.IGNORECASE)
BLUR_CALL_RE = re.compile(
    r"\b(?:blur|createBlurEffect|BlurMaskFilter)\s*\(\s*(?:radius\s*:\s*)?(\d+(?:\.\d+)?)\s*(?:px|f)?\b",
    re.IGNORECASE,
)
JAVA_FACTORY_DECL_RE = re.compile(
    r"\bpublic\s+static\s+[A-Za-z0-9_<>,.\[\]]+\s+(create[A-Za-z0-9_]+)\s*\("
)
SWIFT_HICKS_CALL_RE = re.compile(r"(?<!func\s)\brequireSinglePrimaryCta\s*\(")
MEDIA_HOVER_RE = re.compile(r"@media\b[^{]*\bhover\s*:\s*hover\b", re.IGNORECASE)
HOVER_SELECTOR_RE = re.compile(r":hover\b", re.IGNORECASE)


def strip_comments(text: str, *, css_only: bool = False) -> str:
    """Strip /* */ (and // when not css_only) while preserving string literals and newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote: str | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n and not (text[i] == "*" and (i + 1 < n and text[i + 1] == "/")):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        if not css_only and ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def find_unguarded_css_hovers(css_text: str) -> list[str]:
    """Return any :hover selector outside an enclosing @media (hover: hover) block."""
    cleaned = strip_comments(css_text, css_only=True)
    violations: list[str] = []
    media_stack: list[bool] = []
    buf: list[str] = []
    in_quote: str | None = None
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if in_quote is not None:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(cleaned[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "{":
            prelude = "".join(buf).strip()
            buf.clear()
            is_media = prelude.lower().startswith("@media")
            if is_media:
                media_stack.append(bool(MEDIA_HOVER_RE.search(prelude)))
            else:
                if HOVER_SELECTOR_RE.search(prelude) and not any(media_stack):
                    violations.append(prelude)
                media_stack.append(any(media_stack))
            i += 1
            continue
        if ch == "}":
            buf.clear()
            if media_stack:
                media_stack.pop()
            i += 1
            continue
        if ch == ";":
            buf.clear()
            i += 1
            continue
        buf.append(ch)
        i += 1
    return violations


def _check_banned_tokens(
    raw_text: str, code_text: str, rel: str, errors: list[str], *, check_em_dash: bool
) -> None:
    upper = code_text.upper()
    for code in BANNED_HEX_CODES:
        if f"#{code}" in upper or f"0XFF{code}" in upper or f"0X{code}" in upper:
            errors.append(f"{rel}: forbidden legacy/sapphire hex {code}")
    raw_lower = raw_text.lower()
    for leak in BANNED_LEAK_TOKENS:
        if leak in raw_lower:
            errors.append(f"{rel}: leaked dev/external endpoint token detected")
    if SCALE_ZERO_RE.search(code_text):
        errors.append(f"{rel}: forbidden zero-scale pop animation detected")
    if BARE_100VH_RE.search(code_text):
        errors.append(f"{rel}: forbidden bare 100vh mobile container detected")
    if check_em_dash and EM_DASH in raw_text:
        errors.append(f"{rel}: forbidden U+2014 em-dash detected")
    for m_blur in BLUR_CALL_RE.finditer(code_text):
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
            except (OSError, UnicodeDecodeError) as exc:
                errors.append(f"{rel}: failed to read/decode UTF-8 ({exc.__class__.__name__})")
                continue
            lower = txt.lower()
            for leak in BANNED_LEAK_TOKENS:
                if leak in lower:
                    errors.append(f"{rel}: production bundle leak token detected")
            if path.suffix.lower() == ".css":
                for sel in find_unguarded_css_hovers(txt):
                    errors.append(f"{rel}: unguarded :hover CSS rule detected ({sel})")


def _read_required(repo_root: pathlib.Path, rel_p: pathlib.PurePosixPath, errors: list[str]) -> str:
    try:
        return (repo_root / rel_p).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"{rel_p.as_posix()}: failed to read/decode UTF-8 ({exc.__class__.__name__})")
        return ""


def validate(repo_root: pathlib.Path) -> list[str]:
    errors: list[str] = []

    for rel_p in AUTHORED_FILES:
        abs_p = repo_root / rel_p
        if not abs_p.is_file():
            errors.append(f"Missing required Caliber v2.1 file: {rel_p.as_posix()}")

    if errors:
        return errors

    motion_raw = _read_required(repo_root, ANDROID_MOTION, errors)
    comp_raw = _read_required(repo_root, ANDROID_COMPONENTS, errors)
    async_raw = _read_required(repo_root, ANDROID_ASYNC_ACTION, errors)
    ptr_raw = _read_required(repo_root, ANDROID_PULL_TO_REFRESH, errors)
    uikit_raw = _read_required(repo_root, ANDROID_UI_KIT, errors)
    btest_raw = _read_required(repo_root, ANDROID_BEHAVIOR_TEST, errors)
    strings_raw = _read_required(repo_root, ANDROID_STRINGS, errors)
    manifest_raw = _read_required(repo_root, ANDROID_MANIFEST, errors)
    pkg_raw = _read_required(repo_root, APPLE_PACKAGE, errors)
    swift_raw = _read_required(repo_root, APPLE_SWIFT, errors)
    swift_test_raw = _read_required(repo_root, APPLE_SWIFT_TEST, errors)
    test_raw = _read_required(repo_root, CORE_TEST, errors)
    if errors:
        return errors

    motion_code = strip_comments(motion_raw)
    comp_code = strip_comments(comp_raw)
    async_code = strip_comments(async_raw)
    ptr_code = strip_comments(ptr_raw)
    uikit_code = strip_comments(uikit_raw)
    btest_code = strip_comments(btest_raw)
    pkg_code = strip_comments(pkg_raw)
    swift_code = strip_comments(swift_raw)
    swift_test_code = strip_comments(swift_test_raw)
    test_code = strip_comments(test_raw)

    _check_banned_tokens(motion_raw, motion_code, ANDROID_MOTION.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(comp_raw, comp_code, ANDROID_COMPONENTS.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(async_raw, async_code, ANDROID_ASYNC_ACTION.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(ptr_raw, ptr_code, ANDROID_PULL_TO_REFRESH.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(uikit_raw, uikit_code, ANDROID_UI_KIT.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(btest_raw, btest_code, ANDROID_BEHAVIOR_TEST.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(swift_raw, swift_code, APPLE_SWIFT.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(swift_test_raw, swift_test_code, APPLE_SWIFT_TEST.as_posix(), errors, check_em_dash=True)
    _check_banned_tokens(test_raw, test_code, CORE_TEST.as_posix(), errors, check_em_dash=True)

    # Brand UX ADR: unified Space-Separated Title Case launcher name ("Chaos Terminal") via XML DOM
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", strings_raw, re.IGNORECASE):
        errors.append(f"{ANDROID_STRINGS.as_posix()}: forbidden XML DOCTYPE/ENTITY declaration")
    else:
        try:
            strings_root = ET.fromstring(strings_raw)
            app_names = [
                (el.text or "").strip()
                for el in strings_root.findall("string")
                if el.attrib.get("name") == "app_name"
            ]
            if app_names != ["Chaos Terminal"]:
                errors.append(
                    f'{ANDROID_STRINGS.as_posix()}: app_name must be "Chaos Terminal" (Brand UX ADR), got {app_names!r}'
                )
        except ET.ParseError as exc:
            errors.append(f"{ANDROID_STRINGS.as_posix()}: invalid XML ({exc})")

    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", manifest_raw, re.IGNORECASE):
        errors.append(f"{ANDROID_MANIFEST.as_posix()}: forbidden XML DOCTYPE/ENTITY declaration")
    else:
        try:
            manifest_root = ET.fromstring(manifest_raw)
            android_ns = "{http://schemas.android.com/apk/res/android}"
            if manifest_root.attrib.get("package") != "io.shafthq.chaosterm.android":
                errors.append(
                    f'{ANDROID_MANIFEST.as_posix()}: applicationId/package must remain "io.shafthq.chaosterm.android"'
                )
            app_els = manifest_root.findall("application")
            if len(app_els) != 1 or app_els[0].attrib.get(f"{android_ns}label") != "@string/app_name":
                errors.append(
                    f'{ANDROID_MANIFEST.as_posix()}: single <application> label must reference "@string/app_name"'
                )
        except ET.ParseError as exc:
            errors.append(f"{ANDROID_MANIFEST.as_posix()}: invalid XML ({exc})")

    # 10 motion/UX laws in Android and Apple (comments stripped)
    for law in REQUIRED_MOTION_LAWS:
        if law not in motion_code:
            errors.append(f"{ANDROID_MOTION.as_posix()}: missing motion/UX law {law}")
        if law not in swift_code:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing motion/UX law {law}")

    # Key timing/physics/budget invariants
    for marker in (
        "220L",
        "320L",
        "180L",
        "0.92f",
        "0.55d",
        "ANDROID_MIN_DP = 48",
        "IOS_MIN_PT = 48",
        "PRIMARY_CTA_MAX = 1",
        "MAX_ACK_MS = 100L",
        "MAX_SETTLE_MS = 380L",
        "SIGWINCH_COUNT = 0",
        "MAX_BLUR_PX = 8.0f",
        "HIGH_FREQ_DURATION_MS = 0L",
        "ANIMATOR_DURATION_SCALE",
        "LAYOUT_DIRECTION_RTL",
    ):
        if marker not in motion_code:
            errors.append(f"{ANDROID_MOTION.as_posix()}: missing invariant {marker}")

    for marker in (
        "durationMs = 220",
        "durationMs = 320",
        "durationMs = 180",
        "scaleFrom: Double = 0.92",
        "resistanceC: Double = 0.55",
        "iosMinPt: Double = 48.0",
        "primaryCtaMax = 1",
        "maxAckMs = 100",
        "maxSettleMs = 380",
        "sigwinchCount = 0",
        "maxBlurPx: Double = 8.0",
        "highFrequencyDurationMs = 0",
        "isSystemReduceMotionEnabled",
        "accessibilityReduceMotion",
        "@MainActor",
        "@available(iOS 15, macOS 12, *)",
        "kSlashedZeroOnSelector",
    ):
        if marker not in swift_code:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing invariant {marker}")

    if ".iOS(.v15)" not in pkg_code or ".macOS(.v12)" not in pkg_code:
        errors.append(f"{APPLE_PACKAGE.as_posix()}: missing .iOS(.v15)/.macOS(.v12) platforms")
    if 'name: "CaliberTerminalKitTests"' not in pkg_code:
        errors.append(f"{APPLE_PACKAGE.as_posix()}: missing CaliberTerminalKitTests SwiftPM test target")

    # 12 CaliberKit components, 12 Android factory declarations & 8 states
    for comp in REQUIRED_COMPONENTS:
        if f'"{comp}"' not in comp_code:
            errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing component {comp}")
        if comp not in swift_code:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing component {comp}")

    declared_factories = set(JAVA_FACTORY_DECL_RE.findall(comp_code))
    for factory in REQUIRED_ANDROID_FACTORIES:
        if factory not in declared_factories:
            errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing factory declaration {factory}")

    hicks_calls = SWIFT_HICKS_CALL_RE.findall(swift_code)
    if len(hicks_calls) < 5:
        errors.append(
            f"{APPLE_SWIFT.as_posix()}: expected >= 5 requireSinglePrimaryCta() call sites, found {len(hicks_calls)}"
        )

    for st in REQUIRED_STATES_ANDROID:
        if f'"{st}"' not in comp_code:
            errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing state {st}")

    for st in REQUIRED_STATES_SWIFT:
        if f"case `{st}`" not in swift_code and f"case {st}" not in swift_code:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing state {st}")

    # Caliber v2.1 palette, calm pill prefix & tabular/slashed-zero typography
    comp_upper = comp_code.upper()
    swift_upper = swift_code.upper()
    for code in REQUIRED_HEX_TOKENS:
        if f"0XFF{code}" not in comp_upper:
            errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing Caliber v2.1 token 0xFF{code}")
        if f"0X{code}" not in swift_upper and f"#{code}" not in swift_upper:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing Caliber v2.1 token #{code}")

    if "\\u25CF " not in comp_code:
        errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing calm pill dot prefix")
    if "tnum, zero" not in comp_code:
        errors.append(f"{ANDROID_COMPONENTS.as_posix()}: missing tabular-nums slashed-zero feature setting")
    if "\\u{25CF} " not in swift_code:
        errors.append(f"{APPLE_SWIFT.as_posix()}: missing calm pill dot prefix")
    if "tabular-nums slashed-zero" not in swift_code or ".monospacedDigit()" not in swift_code:
        errors.append(f"{APPLE_SWIFT.as_posix()}: missing tabular-nums slashed-zero typography contract")

    # Unified single-sheet session actions model parity (#325)
    for sym in (
        "CaliberSessionActionKind",
        "CaliberSessionActionsSheetModel",
        "terminateArmTimeoutSeconds: Double = 4.0",
        "dismissesImeOnOpen: Bool = true",
        "launchesNestedDialog: Bool = false",
    ):
        if sym not in swift_code:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing session actions parity symbol {sym}")
    if "testUnifiedSessionActionsSheetContractParity" not in swift_test_code:
        errors.append(f"{APPLE_SWIFT_TEST.as_posix()}: missing testUnifiedSessionActionsSheetContractParity")

    # Interactive async action, pull-to-refresh & staleness cues parity (#352)
    for sym in (
        "PRESS_SCALE = 0.97f",
        "CONFIRM_HOLD_MS = 1200L",
        "formatRelativeStalenessAge(",
        "redactErrorMessage(",
        "createQuietSecondaryTrigger(",
    ):
        if sym not in async_code:
            errors.append(f"{ANDROID_ASYNC_ACTION.as_posix()}: missing async action invariant {sym}")
    for sym in (
        "DARK_CONTAINER_ARGB",
        "LIGHT_CONTAINER_ARGB",
        "computeDampedPullPx(",
        "shouldTriggerRefresh(",
    ):
        if sym not in ptr_code:
            errors.append(f"{ANDROID_PULL_TO_REFRESH.as_posix()}: missing pull-to-refresh invariant {sym}")
    for sym in (
        "CaliberAsyncActionStateMachine",
        "CaliberAsyncActionButton",
        "CaliberPullToRefreshStyle",
        "CaliberRelativeStalenessFormatter",
        "pressScale: Double = 0.97",
        "confirmHoldMs = 1200",
    ):
        if sym not in swift_code:
            errors.append(f"{APPLE_SWIFT.as_posix()}: missing async action parity symbol {sym}")
    if "testCaliberAsyncActionFourPhasePullToRefreshAndStalenessParity" not in swift_test_code:
        errors.append(
            f"{APPLE_SWIFT_TEST.as_posix()}: missing testCaliberAsyncActionFourPhasePullToRefreshAndStalenessParity"
        )

    # TerminalUiKit live wiring check
    for sym in (
        "CaliberTerminalMotion",
        "CaliberTerminalComponents",
        "applyCaliberTabularZero(",
        "caliberMotionDurationMs(",
    ):
        if sym not in uikit_code:
            errors.append(f"{ANDROID_UI_KIT.as_posix()}: missing live helper wiring for {sym}")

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
        "(10 motion laws, 12 Android factories x 8 states, Swift Hick's guards, 0ms PTY gate, 0 banned tokens/leaks)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
