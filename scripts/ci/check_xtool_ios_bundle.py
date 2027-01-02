#!/usr/bin/env python3
"""Fast Linux/Windows structural CI gate for the xtool iOS SwiftPM app bundle (#337)."""
from __future__ import annotations

import json
import pathlib
import plistlib
import re
import struct
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
SCRIPTS_ROOT = SCRIPT_DIR.parent
REPO_ROOT = SCRIPTS_ROOT.parent
if str(SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_ROOT))

import ct_version  # noqa: E402
from ci import check_caliber_v21_terminal_ux as caliber_gate  # noqa: E402

APPLE_ROOT = pathlib.PurePosixPath("apple-client/CaliberTerminalKit")
PACKAGE_SWIFT = APPLE_ROOT / "Package.swift"
XTOOL_YML = APPLE_ROOT / "xtool.yml"
INFO_PLIST = APPLE_ROOT / "Support/Info.xtool.plist"
APP_ICON = APPLE_ROOT / "Support/AppIcon.png"
APP_MAIN_SWIFT = APPLE_ROOT / "App/ChaosTerminalApp/ChaosTerminalApp.swift"
PAIRING_STATE_SWIFT = APPLE_ROOT / "Sources/CaliberAppPairingAndState.swift"
LIVE_TRANSPORT_SWIFT = APPLE_ROOT / "Sources/CaliberLiveTransport.swift"
QR_SCANNER_SWIFT = APPLE_ROOT / "Sources/CaliberQrScannerSheet.swift"
PAIRING_TEST_SWIFT = APPLE_ROOT / "Tests/CaliberTerminalKitTests/CaliberAppPairingAndStateTests.swift"
LIVE_TRANSPORT_TEST_SWIFT = APPLE_ROOT / "Tests/CaliberTerminalKitTests/CaliberLiveTransportE2ETests.swift"
QR_SCANNER_TEST_SWIFT = APPLE_ROOT / "Tests/CaliberTerminalKitTests/CaliberQrScannerTests.swift"
SHARED_PAIRING_VECTORS = pathlib.PurePosixPath("protocol-core/src/test/resources/fixtures/single-qr-pairing-v1-vectors.json")

EXPECTED_BUNDLE_ID = "io.shafthq.chaosterm.ios"
EXPECTED_PRODUCT = "ChaosTerminalApp"
EXPECTED_DISPLAY_NAME = "Chaos Terminal"
EXPECTED_PLACEHOLDER_HOST = "192.0.2.10"
FORBIDDEN_BG_MODES = frozenset({"location", "audio", "voip"})
RFC1918_LITERAL_RE = re.compile(
    r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)

AUTOMATIC_APP_LIB_RE = re.compile(
    r'\.library\s*\(\s*name\s*:\s*"ChaosTerminalApp"\s*,\s*targets\s*:\s*\[\s*"ChaosTerminalApp"\s*\]\s*\)',
    re.DOTALL,
)
TYPED_APP_LIB_RE = re.compile(
    r'\.library\s*\(\s*name\s*:\s*"ChaosTerminalApp"\s*,\s*type\s*:',
    re.DOTALL,
)
EXECUTABLE_PRODUCT_RE = re.compile(r"\.executable\s*\(", re.DOTALL)


def _parse_simple_yaml(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        parsed[key.strip()] = val.strip().strip('"').strip("'")
    return parsed


def _contains_xcode_macro(obj: object) -> bool:
    if isinstance(obj, str):
        return "$(" in obj
    if isinstance(obj, dict):
        return any(_contains_xcode_macro(k) or _contains_xcode_macro(v) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_xcode_macro(v) for v in obj)
    return False


def validate(repo_root: pathlib.Path) -> list[str]:
    errors: list[str] = []

    required_files = (
        PACKAGE_SWIFT,
        XTOOL_YML,
        INFO_PLIST,
        APP_ICON,
        APP_MAIN_SWIFT,
        PAIRING_STATE_SWIFT,
        LIVE_TRANSPORT_SWIFT,
        QR_SCANNER_SWIFT,
        PAIRING_TEST_SWIFT,
        LIVE_TRANSPORT_TEST_SWIFT,
        QR_SCANNER_TEST_SWIFT,
    )
    for rel in required_files:
        if not (repo_root / rel).is_file():
            errors.append(f"Missing required xtool iOS bundle file: {rel.as_posix()}")
    if errors:
        return errors

    # 1. Validate xtool.yml
    xtool_raw = (repo_root / XTOOL_YML).read_text(encoding="utf-8")
    xtool_cfg = _parse_simple_yaml(xtool_raw)
    if xtool_cfg.get("version") != "1":
        errors.append(f"{XTOOL_YML.as_posix()}: version must be 1, got {xtool_cfg.get('version')!r}")
    if xtool_cfg.get("bundleID") != EXPECTED_BUNDLE_ID:
        errors.append(
            f"{XTOOL_YML.as_posix()}: bundleID must be {EXPECTED_BUNDLE_ID!r}, got {xtool_cfg.get('bundleID')!r}"
        )
    if xtool_cfg.get("product") != EXPECTED_PRODUCT:
        errors.append(
            f"{XTOOL_YML.as_posix()}: product must be {EXPECTED_PRODUCT!r}, got {xtool_cfg.get('product')!r}"
        )
    if xtool_cfg.get("infoPath") != "Support/Info.xtool.plist":
        errors.append(
            f"{XTOOL_YML.as_posix()}: infoPath must be 'Support/Info.xtool.plist', got {xtool_cfg.get('infoPath')!r}"
        )
    if xtool_cfg.get("iconPath") != "Support/AppIcon.png":
        errors.append(
            f"{XTOOL_YML.as_posix()}: iconPath must be 'Support/AppIcon.png', got {xtool_cfg.get('iconPath')!r}"
        )

    # 2. Validate Package.swift automatic .library product (NOT .executable, NOT explicit static/dynamic)
    pkg_raw = (repo_root / PACKAGE_SWIFT).read_text(encoding="utf-8")
    pkg_code = caliber_gate.strip_comments(pkg_raw)
    if not AUTOMATIC_APP_LIB_RE.search(pkg_code):
        errors.append(
            f'{PACKAGE_SWIFT.as_posix()}: missing automatic .library(name: "ChaosTerminalApp", targets: ["ChaosTerminalApp"]) product'
        )
    if TYPED_APP_LIB_RE.search(pkg_code):
        errors.append(
            f"{PACKAGE_SWIFT.as_posix()}: ChaosTerminalApp library must be automatic (no explicit type:)"
        )
    if EXECUTABLE_PRODUCT_RE.search(pkg_code):
        errors.append(
            f"{PACKAGE_SWIFT.as_posix()}: xtool iOS apps must not declare .executable(...) products"
        )
    if '.library(name: "CaliberTerminalKit", targets: ["CaliberTerminalKit"])' not in pkg_code:
        errors.append(f"{PACKAGE_SWIFT.as_posix()}: CaliberTerminalKit library product must remain intact")
    if 'path: "App/ChaosTerminalApp"' not in pkg_code:
        errors.append(
            f"{PACKAGE_SWIFT.as_posix()}: ChaosTerminalApp target must use non-overlapping path 'App/ChaosTerminalApp'"
        )

    # 3. Validate Support/Info.xtool.plist (zero Xcode macros, DTPlatformName=iphoneos, CalVer bijection)
    plist_bytes = (repo_root / INFO_PLIST).read_bytes()
    plist_text = plist_bytes.decode("utf-8", errors="replace")
    if "$(" in plist_text:
        errors.append(f"{INFO_PLIST.as_posix()}: forbidden Xcode $(...) macro detected")
    try:
        plist_obj = plistlib.loads(plist_bytes)
    except Exception as exc:
        errors.append(f"{INFO_PLIST.as_posix()}: invalid XML property list ({exc})")
        plist_obj = {}
    if not isinstance(plist_obj, dict):
        errors.append(f"{INFO_PLIST.as_posix()}: root must be a dictionary")
    else:
        if _contains_xcode_macro(plist_obj):
            errors.append(f"{INFO_PLIST.as_posix()}: forbidden Xcode $(...) macro inside decoded values")
        if plist_obj.get("DTPlatformName") != "iphoneos":
            errors.append(
                f"{INFO_PLIST.as_posix()}: DTPlatformName must be 'iphoneos', got {plist_obj.get('DTPlatformName')!r}"
            )
        if plist_obj.get("CFBundleSupportedPlatforms") != ["iPhoneOS"]:
            errors.append(
                f"{INFO_PLIST.as_posix()}: CFBundleSupportedPlatforms must be ['iPhoneOS'], got {plist_obj.get('CFBundleSupportedPlatforms')!r}"
            )
        if plist_obj.get("CFBundleDisplayName") != EXPECTED_DISPLAY_NAME:
            errors.append(
                f"{INFO_PLIST.as_posix()}: CFBundleDisplayName must be {EXPECTED_DISPLAY_NAME!r}, got {plist_obj.get('CFBundleDisplayName')!r}"
            )
        if plist_obj.get("CFBundleIdentifier") != EXPECTED_BUNDLE_ID:
            errors.append(
                f"{INFO_PLIST.as_posix()}: CFBundleIdentifier must be {EXPECTED_BUNDLE_ID!r}, got {plist_obj.get('CFBundleIdentifier')!r}"
            )
        if "CFBundleExecutable" in plist_obj:
            errors.append(f"{INFO_PLIST.as_posix()}: CFBundleExecutable must be omitted (set by xtool)")
        ats = plist_obj.get("NSAppTransportSecurity")
        if not isinstance(ats, dict) or ats.get("NSAllowsArbitraryLoads") is not False:
            errors.append(
                f"{INFO_PLIST.as_posix()}: NSAppTransportSecurity.NSAllowsArbitraryLoads must be false"
            )
        for key in ("NSCameraUsageDescription", "NSLocalNetworkUsageDescription"):
            val = plist_obj.get(key)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{INFO_PLIST.as_posix()}: missing non-empty {key}")
        bg_modes = plist_obj.get("UIBackgroundModes")
        if bg_modes is not None:
            if not isinstance(bg_modes, list):
                errors.append(
                    f"{INFO_PLIST.as_posix()}: UIBackgroundModes must be a list when present, got {type(bg_modes).__name__}"
                )
            else:
                for mode in bg_modes:
                    if str(mode).strip().lower() in FORBIDDEN_BG_MODES:
                        errors.append(f"{INFO_PLIST.as_posix()}: forbidden UIBackgroundModes entry {mode!r}")

        short_ver = plist_obj.get("CFBundleShortVersionString")
        bundle_ver = plist_obj.get("CFBundleVersion")
        if not isinstance(short_ver, str) or not ct_version.is_commit_version(short_ver):
            errors.append(
                f"{INFO_PLIST.as_posix()}: CFBundleShortVersionString must be concrete CalVer, got {short_ver!r}"
            )
        else:
            expected_code = str(ct_version.version_to_android_code(short_ver))
            if str(bundle_ver) != expected_code:
                errors.append(
                    f"{INFO_PLIST.as_posix()}: CFBundleVersion {bundle_ver!r} does not match CalVer code {expected_code!r}"
                )

    # 4. Validate Support/AppIcon.png (1024x1024 opaque RGB PNG, IHDR chunk, color_type=2)
    icon_bytes = (repo_root / APP_ICON).read_bytes()
    if len(icon_bytes) < 26 or icon_bytes[:8] != b"\x89PNG\r\n\x1a\n" or icon_bytes[12:16] != b"IHDR":
        errors.append(f"{APP_ICON.as_posix()}: invalid PNG/IHDR header")
    else:
        width, height = struct.unpack(">II", icon_bytes[16:24])
        color_type = icon_bytes[25]
        if width != 1024 or height != 1024:
            errors.append(f"{APP_ICON.as_posix()}: expected 1024x1024 PNG, got {width}x{height}")
        if color_type != 2:
            errors.append(
                f"{APP_ICON.as_posix()}: iOS AppIcon.png must be opaque RGB (PNG color_type=2), got {color_type}"
            )

    # 5. Validate ChaosTerminalApp Swift entry point & Caliber v2.1 parity
    app_raw = (repo_root / APP_MAIN_SWIFT).read_text(encoding="utf-8")
    app_code = caliber_gate.strip_comments(app_raw)
    for required_marker in (
        "@main",
        "struct ChaosTerminalApp: App",
        "import CaliberTerminalKit",
        "CaliberPalette",
        "CaliberReconnectStateMachine",
        "CaliberKeychainVault",
        "CaliberSessionActionsSheetModel",
        "CaliberSudoGuardPolicy",
        "CaliberAppBundleVersion",
        "CaliberPairingUriParser",
        "CaliberLiveTransportClient",
        "CaliberQrPairingSheetView",
    ):
        if required_marker not in app_code:
            errors.append(f"{APP_MAIN_SWIFT.as_posix()}: missing required symbol/integration {required_marker!r}")

    for forbidden_stub in (
        "pending handshake",
        "pending live daemon link",
    ):
        if forbidden_stub in app_code:
            errors.append(f"{APP_MAIN_SWIFT.as_posix()}: legacy queued stub {forbidden_stub!r} must be replaced by live transport RPCs")

    for checked_rel in (
        XTOOL_YML,
        PACKAGE_SWIFT,
        INFO_PLIST,
        APP_MAIN_SWIFT,
        PAIRING_STATE_SWIFT,
        LIVE_TRANSPORT_SWIFT,
        QR_SCANNER_SWIFT,
        PAIRING_TEST_SWIFT,
        LIVE_TRANSPORT_TEST_SWIFT,
        QR_SCANNER_TEST_SWIFT,
    ):
        raw = (repo_root / checked_rel).read_text(encoding="utf-8")
        if "xcode.xip" in raw.lower():
            errors.append(f"{checked_rel.as_posix()}: must not reference proprietary Xcode.xip payload")
    for swift_rel in (
        APP_MAIN_SWIFT,
        PAIRING_STATE_SWIFT,
        LIVE_TRANSPORT_SWIFT,
        QR_SCANNER_SWIFT,
        PAIRING_TEST_SWIFT,
        LIVE_TRANSPORT_TEST_SWIFT,
        QR_SCANNER_TEST_SWIFT,
    ):
        raw = (repo_root / swift_rel).read_text(encoding="utf-8")
        code = caliber_gate.strip_comments(raw)
        caliber_gate._check_banned_tokens(raw, code, swift_rel.as_posix(), errors, check_em_dash=True)

    # 6. Validate RFC 5737 placeholder host (192.0.2.10) and zero RFC 1918 literals in App/ and Sources/
    pairing_code = caliber_gate.strip_comments((repo_root / PAIRING_STATE_SWIFT).read_text(encoding="utf-8"))
    if f'defaultPlaceholderHost = "{EXPECTED_PLACEHOLDER_HOST}"' not in pairing_code:
        errors.append(
            f'{PAIRING_STATE_SWIFT.as_posix()}: defaultPlaceholderHost must be "{EXPECTED_PLACEHOLDER_HOST}" (RFC 5737)'
        )
    for required_v1_token in ('requiredPath = "/v1"', 'requiredTlsProtocol = "TLSv1.3"', 'params["serverSpki"]', 'params["nextServerSpki"]', 'params["clientSpki"]'):
        if required_v1_token not in pairing_code:
            errors.append(
                f"{PAIRING_STATE_SWIFT.as_posix()}: missing canonical chaosterm://pair/v1 token {required_v1_token!r}"
            )
    if "CaliberPairingUriParser.defaultPlaceholderUri" not in app_code:
        errors.append(
            f"{APP_MAIN_SWIFT.as_posix()}: pairing field must use CaliberPairingUriParser.defaultPlaceholderUri"
        )
    if "chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64-hex>&..." not in app_code:
        errors.append(
            f"{APP_MAIN_SWIFT.as_posix()}: pairing error prompt must cite chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64-hex>&..."
        )
    vectors_path = repo_root / SHARED_PAIRING_VECTORS
    if (repo_root / "protocol-core").is_dir():
        if not vectors_path.is_file():
            errors.append(f"Missing shared pairing golden vector fixture: {SHARED_PAIRING_VECTORS.as_posix()}")
        else:
            try:
                vec_data = json.loads(vectors_path.read_text(encoding="utf-8"))
                if not isinstance(vec_data.get("valid"), list) or not vec_data["valid"]:
                    errors.append(f"{SHARED_PAIRING_VECTORS.as_posix()}: must contain non-empty 'valid' vector list")
                if not isinstance(vec_data.get("invalid"), list) or not vec_data["invalid"]:
                    errors.append(f"{SHARED_PAIRING_VECTORS.as_posix()}: must contain non-empty 'invalid' vector list")
            except Exception as exc:
                errors.append(f"{SHARED_PAIRING_VECTORS.as_posix()}: invalid JSON ({exc})")
    for subdir in ("App", "Sources"):
        base_dir = repo_root / APPLE_ROOT / subdir
        if base_dir.is_dir():
            for swift_path in sorted(base_dir.rglob("*.swift")):
                swift_text = swift_path.read_text(encoding="utf-8")
                hit = RFC1918_LITERAL_RE.search(swift_text)
                if hit:
                    rel_str = swift_path.relative_to(repo_root).as_posix()
                    errors.append(
                        f"{rel_str}: forbidden RFC 1918 IP literal {hit.group(0)!r} in production Swift UI/source (use RFC 5737 {EXPECTED_PLACEHOLDER_HOST})"
                    )

    return errors


def main() -> int:
    errors = validate(REPO_ROOT)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        print(f"xtool iOS bundle structural gate failed with {len(errors)} violation(s).", file=sys.stderr)
        return 1
    print(
        "OK: xtool iOS bundle structural gate passed "
        "(xtool.yml, automatic .library ChaosTerminalApp, zero-macro iphoneos Info.xtool.plist, 1024px AppIcon, Caliber v2.1)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
