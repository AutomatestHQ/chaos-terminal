#!/usr/bin/env python3
"""BrowserStack App Automate real iOS device smoke verifier for xtool-built .ipa artifacts (#268, #419, #420).

Zero extra dependencies (Python stdlib only). Strict secret hygiene:
  - Reads BROWSERSTACK_USERNAME and BROWSERSTACK_ACCESS_KEY from environment only.
  - Never prints, logs, or returns credentials or Basic auth headers.
  - Refuses HTTP redirects so Basic Auth credentials cannot leak off-host.
  - Always deletes the temporary BrowserStack session and uploaded .ipa in finally.
"""

from __future__ import annotations

import argparse
import base64
import html
import http.client
import json
import os
from pathlib import Path
import plistlib
import re
import sys
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

API_BASE_URL = "https://api-cloud.browserstack.com/app-automate"
HUB_BASE_URL = "https://hub-cloud.browserstack.com/wd/hub"
ALLOWED_BROWSERSTACK_HOSTS: frozenset[str] = frozenset(
    {"api-cloud.browserstack.com", "hub-cloud.browserstack.com"}
)
EXPECTED_BUNDLE_ID = "io.shafthq.chaosterm.ios"
PREFERRED_IOS_DEVICES: tuple[str, ...] = (
    "iPhone 15",
    "iPhone 16",
    "iPhone 15 Pro",
    "iPhone 16 Pro",
    "iPhone 15 Plus",
    "iPhone 16 Plus",
    "iPhone 14",
)
REQUIRED_UI_MARKERS: tuple[tuple[str, str], ...] = (
    ("brand_boot", "Chaos Terminal"),
    ("pair_chip", "Pair"),
    ("settings_chip", "Cfg"),
    ("send_cta", "Send"),
    ("keybar_esc", "ESC"),
    ("keybar_tab", "TAB"),
    ("keybar_ctrl_c", "CTRL+C"),
)
FORBIDDEN_UI_MARKERS: tuple[str, ...] = (
    "pending handshake",
    "pending live daemon link",
)
_BS_APP_URL_RE = re.compile(r"^bs://[0-9a-fA-F]{16,128}$")
_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,128}$")
_MAX_ERR_READ_BYTES = 4096
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_MAX_PLIST_BYTES = 1 * 1024 * 1024
_NETWORK_ERRORS = (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) refused to protect BrowserStack credentials",
            headers,
            fp,
        )


def _validate_browserstack_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.username or parsed.password:
        raise ValueError("Credentials must never be embedded in URLs")
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_BROWSERSTACK_HOSTS:
        raise ValueError(f"Disallowed BrowserStack URL target: {parsed.scheme}://{parsed.hostname or ''}")
    if parsed.port not in (None, 443):
        raise ValueError(f"Disallowed BrowserStack port: {parsed.port}")
    return url


def _contains_any_secret(text: str, *, username: str, access_key: str, auth_header: str) -> bool:
    raw_b64 = auth_header.removeprefix("Basic ").strip() if auth_header.startswith("Basic ") else ""
    encoded_b64 = urllib.parse.quote(raw_b64, safe="") if raw_b64 else ""
    for candidate in (
        auth_header,
        raw_b64,
        encoded_b64,
        urllib.parse.quote(access_key, safe="") if access_key else "",
        urllib.parse.quote(username, safe="") if username else "",
        username,
    ):
        if candidate and len(candidate) >= 4 and candidate in text:
            return True
    if access_key and len(access_key) >= 2 and access_key in text:
        return True
    return False


def _scrub_secrets(text: str, *, username: str, access_key: str, auth_header: str) -> str:
    if _contains_any_secret(text, username=username, access_key=access_key, auth_header=auth_header):
        return "[REDACTED]"
    return text


def _make_auth_header(username: str, access_key: str) -> str:
    token = base64.b64encode(f"{username}:{access_key}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def _read_http_error(exc: urllib.error.HTTPError) -> str:
    body_text = ""
    try:
        if exc.fp is not None:
            raw = exc.read(_MAX_ERR_READ_BYTES)
            if isinstance(raw, bytes):
                body_text = raw.decode("utf-8", errors="replace").strip()
            elif isinstance(raw, str):
                body_text = raw.strip()
    except Exception:
        body_text = ""
    finally:
        try:
            exc.close()
        except Exception:
            pass
    reason = str(exc.reason or "").strip()
    if reason and body_text and reason not in body_text:
        return f"{reason}: {body_text[:500]}"
    return (body_text or reason or "HTTP error")[:500]


def _default_urlopen(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
    _validate_browserstack_url(req.full_url)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        data = resp.read(_MAX_RESPONSE_BYTES + 1)
        if len(data) > _MAX_RESPONSE_BYTES:
            raise ValueError(f"BrowserStack HTTP response exceeded {_MAX_RESPONSE_BYTES} bytes")
        return int(resp.status), data


def validate_ipa_archive(ipa_path: Path) -> Path:
    if ipa_path.is_symlink():
        raise ValueError(f"Refusing symlink .ipa path: {ipa_path}")
    if not ipa_path.is_file():
        raise FileNotFoundError(f"Missing .ipa file: {ipa_path}")
    if ipa_path.suffix.lower() != ".ipa":
        raise ValueError(f"Expected .ipa archive, got: {ipa_path.name}")
    with zipfile.ZipFile(ipa_path, "r") as zf:
        names = set(zf.namelist())
        plist_entry = "Payload/ChaosTerminalApp.app/Info.plist"
        exec_entry = "Payload/ChaosTerminalApp.app/ChaosTerminalApp"
        if plist_entry not in names:
            raise ValueError(f"IPA missing {plist_entry}")
        if exec_entry not in names:
            raise ValueError(f"IPA missing {exec_entry}")
        plist_info = zf.getinfo(plist_entry)
        if plist_info.file_size > _MAX_PLIST_BYTES:
            raise ValueError(f"IPA Info.plist exceeds {_MAX_PLIST_BYTES} bytes")
        info = plistlib.loads(zf.read(plist_entry))
        if not isinstance(info, dict):
            raise ValueError("IPA Info.plist root must be a dictionary")
        if info.get("CFBundleIdentifier") != EXPECTED_BUNDLE_ID:
            raise ValueError(f"Unexpected CFBundleIdentifier: {info.get('CFBundleIdentifier')!r}")
        if info.get("DTPlatformName") != "iphoneos":
            raise ValueError(f"Unexpected DTPlatformName: {info.get('DTPlatformName')!r}")
    return ipa_path


def _parse_ios_version_tuple(raw: object) -> tuple[int, int, int] | None:
    s = str(raw or "").strip()
    parts = re.findall(r"\d+", s)
    if not parts:
        return None
    nums = [int(p) for p in parts[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def select_real_ios_device(
    devices: list[dict[str, Any]],
    *,
    preferred_device: str | None = None,
    preferred_os_version: str | None = None,
    min_ios_major: int = 16,
) -> tuple[str, str]:
    """Select an available real physical iPhone running iOS >= 16 from BrowserStack catalog."""
    candidates: list[tuple[int, tuple[int, int, int], str, str]] = []
    pref_dev_norm = (preferred_device or "").strip().lower()
    pref_ver_norm = (preferred_os_version or "").strip()

    for entry in devices:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("os", "")).strip().lower() != "ios":
            continue
        if entry.get("realMobile") is not True:
            continue
        dev_name = str(entry.get("device", "")).strip()
        os_ver = str(entry.get("os_version", "")).strip()
        if not dev_name.startswith("iPhone"):
            continue
        ver_tuple = _parse_ios_version_tuple(os_ver)
        if ver_tuple is None or ver_tuple[0] < min_ios_major:
            continue
        if pref_dev_norm and dev_name.lower() != pref_dev_norm:
            continue
        if pref_ver_norm and os_ver != pref_ver_norm:
            continue
        if dev_name in PREFERRED_IOS_DEVICES:
            rank = PREFERRED_IOS_DEVICES.index(dev_name)
        else:
            rank = len(PREFERRED_IOS_DEVICES) + 10
        candidates.append((rank, ver_tuple, dev_name, os_ver))

    if not candidates:
        raise RuntimeError(
            f"No real BrowserStack iPhone with iOS >= {min_ios_major} matched "
            f"(device={preferred_device!r}, os_version={preferred_os_version!r})"
        )

    def _sort_key(item: tuple[int, tuple[int, int, int], str, str]) -> tuple[int, int, tuple[int, int, int]]:
        rank, ver_tuple, _dev, os_ver = item
        is_cutting_edge = 1 if (ver_tuple[0] >= 27 or "beta" in os_ver.lower()) else 0
        neg_ver = (-ver_tuple[0], -ver_tuple[1], -ver_tuple[2])
        return (rank, is_cutting_edge, neg_ver)

    candidates.sort(key=_sort_key)
    chosen = candidates[0]
    return chosen[2], chosen[3]


def evaluate_ui_source(source_xml: str) -> dict[str, Any]:
    """Assert required Chaos Terminal Caliber v2.1 UI markers and absence of queued stubs."""
    normalized = html.unescape(source_xml)
    normalized_lower = normalized.lower()
    checks: dict[str, bool] = {}
    missing: list[str] = []
    for key, marker in REQUIRED_UI_MARKERS:
        ok = marker in normalized
        checks[key] = ok
        if not ok:
            missing.append(key)
    forbidden_hits = [tok for tok in FORBIDDEN_UI_MARKERS if tok.lower() in normalized_lower]
    checks["no_queued_stubs"] = len(forbidden_hits) == 0
    return {
        "ok": len(missing) == 0 and len(forbidden_hits) == 0,
        "checks": checks,
        "missing": missing,
        "forbidden_hits": forbidden_hits,
        "source_len": len(source_xml),
    }


def _http_json(
    url: str,
    *,
    method: str,
    auth_header: str,
    username: str,
    access_key: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 60.0,
    opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] = _default_urlopen,
) -> tuple[int, Any]:
    _validate_browserstack_url(url)
    headers = {
        "Authorization": auth_header,
        "User-Agent": "chaos-terminal-browserstack-ci/1.0",
    }
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        status, raw = opener(req, timeout)
    except urllib.error.HTTPError as exc:
        safe_body = _scrub_secrets(
            _read_http_error(exc), username=username, access_key=access_key, auth_header=auth_header
        )
        raise RuntimeError(f"BrowserStack HTTP {exc.code} on {method} {url}: {safe_body}") from None
    except _NETWORK_ERRORS as exc:
        detail = str(getattr(exc, "reason", exc))
        safe_reason = _scrub_secrets(detail, username=username, access_key=access_key, auth_header=auth_header)
        raise RuntimeError(f"BrowserStack network error on {method} {url}: {safe_reason}") from None
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return status, {}
    try:
        return status, json.loads(text)
    except json.JSONDecodeError:
        safe_text = _scrub_secrets(text[:300], username=username, access_key=access_key, auth_header=auth_header)
        raise RuntimeError(f"Non-JSON response (HTTP {status}) from {url}: {safe_text}") from None


def _upload_ipa(
    ipa_path: Path,
    *,
    auth_header: str,
    username: str,
    access_key: str,
    opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] = _default_urlopen,
) -> tuple[str, str]:
    boundary = f"----ChaosTerminalBoundary{uuid.uuid4().hex}"
    safe_filename = re.sub(r"[^A-Za-z0-9._-]", "_", ipa_path.name)
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{safe_filename}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + ipa_path.read_bytes() + f"\r\n--{boundary}--\r\n".encode("utf-8")

    url = f"{API_BASE_URL}/upload"
    _validate_browserstack_url(url)
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": auth_header,
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "chaos-terminal-browserstack-ci/1.0",
        },
    )
    try:
        status, raw = opener(req, 120.0)
    except urllib.error.HTTPError as exc:
        safe_body = _scrub_secrets(
            _read_http_error(exc), username=username, access_key=access_key, auth_header=auth_header
        )
        raise RuntimeError(f"BrowserStack IPA upload failed (HTTP {exc.code}): {safe_body}") from None
    except _NETWORK_ERRORS as exc:
        detail = str(getattr(exc, "reason", exc))
        safe_reason = _scrub_secrets(detail, username=username, access_key=access_key, auth_header=auth_header)
        raise RuntimeError(f"BrowserStack IPA upload network error: {safe_reason}") from None

    text = raw.decode("utf-8", errors="replace").strip()
    try:
        resp = json.loads(text)
    except json.JSONDecodeError:
        safe_text = _scrub_secrets(text[:300], username=username, access_key=access_key, auth_header=auth_header)
        raise RuntimeError(f"Non-JSON BrowserStack upload response (HTTP {status}): {safe_text}") from None
    if not isinstance(resp, dict):
        raise RuntimeError(f"Unexpected BrowserStack upload response type (HTTP {status}): {type(resp).__name__}")
    app_url = str(resp.get("app_url") or "")
    if status != 200 or not _BS_APP_URL_RE.fullmatch(app_url):
        raise RuntimeError(f"Unexpected BrowserStack upload response (HTTP {status}): keys={sorted(resp)}")
    return app_url, app_url.removeprefix("bs://")


def run_browserstack_ios_smoke(
    ipa_path: Path,
    *,
    username: str,
    access_key: str,
    preferred_device: str | None = None,
    preferred_os_version: str | None = None,
    project_name: str = "Chaos Terminal",
    build_name: str = "ci-apple-local",
    session_name: str = "ios-xtool-ipa-smoke",
    keep_app: bool = False,
    poll_timeout_s: float = 30.0,
    poll_interval_s: float = 2.0,
    opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] = _default_urlopen,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    validate_ipa_archive(ipa_path)
    auth_header = _make_auth_header(username, access_key)

    _st_dev, devices_doc = _http_json(
        f"{API_BASE_URL}/devices.json",
        method="GET",
        auth_header=auth_header,
        username=username,
        access_key=access_key,
        timeout=30.0,
        opener=opener,
    )
    if not isinstance(devices_doc, list):
        raise RuntimeError("BrowserStack devices.json did not return a device list")
    device_name, os_version = select_real_ios_device(
        devices_doc,
        preferred_device=preferred_device,
        preferred_os_version=preferred_os_version,
    )

    app_url, app_id = _upload_ipa(
        ipa_path,
        auth_header=auth_header,
        username=username,
        access_key=access_key,
        opener=opener,
    )

    session_id = ""
    session_closed = False
    app_deleted = False
    ui_eval: dict[str, Any] = {"ok": False, "checks": {}, "missing": ["session_not_started"], "forbidden_hits": []}
    last_poll_error = ""
    passed = False

    try:
        caps = {
            "capabilities": {
                "alwaysMatch": {
                    "platformName": "ios",
                    "appium:platformVersion": os_version,
                    "appium:deviceName": device_name,
                    "appium:app": app_url,
                    "bstack:options": {
                        "appiumVersion": "2.6.0",
                        "projectName": project_name,
                        "buildName": build_name,
                        "sessionName": session_name,
                        "idleTimeout": 60,
                    },
                }
            }
        }
        _st_sess, sess_resp = _http_json(
            f"{HUB_BASE_URL}/session",
            method="POST",
            auth_header=auth_header,
            username=username,
            access_key=access_key,
            payload=caps,
            timeout=180.0,
            opener=opener,
        )
        val = sess_resp.get("value") if isinstance(sess_resp, dict) else None
        if isinstance(val, dict) and val.get("error"):
            err_msg = _scrub_secrets(
                str(val.get("message") or val.get("error")),
                username=username,
                access_key=access_key,
                auth_header=auth_header,
            )
            raise RuntimeError(f"BrowserStack session creation failed: {err_msg}")
        raw_sid = (val.get("sessionId") if isinstance(val, dict) else None) or (
            sess_resp.get("sessionId") if isinstance(sess_resp, dict) else None
        )
        candidate_sid = str(raw_sid or "").strip()
        if not _SAFE_SESSION_ID_RE.fullmatch(candidate_sid):
            raise RuntimeError("BrowserStack session creation returned invalid sessionId")
        session_id = candidate_sid

        deadline = time.monotonic() + max(0.0, float(poll_timeout_s))
        while True:
            try:
                _st_src, src_resp = _http_json(
                    f"{HUB_BASE_URL}/session/{session_id}/source",
                    method="GET",
                    auth_header=auth_header,
                    username=username,
                    access_key=access_key,
                    timeout=60.0,
                    opener=opener,
                )
            except RuntimeError as exc:
                last_poll_error = str(exc)
                src_xml = ""
            else:
                src_val = src_resp.get("value") if isinstance(src_resp, dict) else ""
                if isinstance(src_val, dict) and src_val.get("error"):
                    last_poll_error = _scrub_secrets(
                        str(src_val.get("message") or src_val.get("error")),
                        username=username,
                        access_key=access_key,
                        auth_header=auth_header,
                    )
                    src_xml = ""
                else:
                    src_xml = src_val if isinstance(src_val, str) else ""
            if src_xml:
                ui_eval = evaluate_ui_source(src_xml)
                if ui_eval["ok"]:
                    passed = True
                    break
            if time.monotonic() >= deadline:
                break
            sleep_fn(max(0.05, float(poll_interval_s)))

        status_arg = {
            "status": "passed" if passed else "failed",
            "reason": (
                "Verified Chaos Terminal iOS UI markers with zero queued stubs"
                if passed
                else f"Missing={ui_eval['missing']} forbidden={ui_eval['forbidden_hits']}"
            ),
        }
        exec_payload = {
            "script": f"browserstack_executor: {json.dumps({'action': 'setSessionStatus', 'arguments': status_arg})}",
            "args": [],
        }
        try:
            _http_json(
                f"{HUB_BASE_URL}/session/{session_id}/execute/sync",
                method="POST",
                auth_header=auth_header,
                username=username,
                access_key=access_key,
                payload=exec_payload,
                timeout=30.0,
                opener=opener,
            )
        except Exception:
            pass
    finally:
        if session_id:
            try:
                _http_json(
                    f"{HUB_BASE_URL}/session/{session_id}",
                    method="DELETE",
                    auth_header=auth_header,
                    username=username,
                    access_key=access_key,
                    timeout=30.0,
                    opener=opener,
                )
                session_closed = True
            except Exception:
                session_closed = False
        if not keep_app and app_id:
            try:
                _http_json(
                    f"{API_BASE_URL}/app/delete/{app_id}",
                    method="DELETE",
                    auth_header=auth_header,
                    username=username,
                    access_key=access_key,
                    timeout=30.0,
                    opener=opener,
                )
                app_deleted = True
            except Exception:
                app_deleted = False

    result = {
        "ok": passed,
        "skipped": False,
        "device": device_name,
        "os_version": os_version,
        "session_id": session_id,
        "assertions": ui_eval,
        "cleaned_up": {
            "session_closed": session_closed,
            "app_deleted": app_deleted,
        },
    }
    if not passed:
        extra = f" last_poll_error={last_poll_error}" if last_poll_error else ""
        raise RuntimeError(
            f"Real iPhone UI verification failed on {device_name} (iOS {os_version}): "
            f"missing={ui_eval['missing']} forbidden={ui_eval['forbidden_hits']}{extra}"
        )
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify xtool .ipa on a real BrowserStack iOS device (#268, #419, #420)")
    ap.add_argument("--ipa", required=True, type=Path, help="Path to unsigned/resignable ChaosTerminalApp .ipa")
    ap.add_argument("--device", default=None, help="Optional explicit BrowserStack iPhone device name")
    ap.add_argument("--os-version", default=None, help="Optional explicit iOS version")
    ap.add_argument("--project-name", default="Chaos Terminal")
    ap.add_argument("--build-name", default=f"ci-apple-{os.environ.get('GITHUB_RUN_ID', 'local')}")
    ap.add_argument("--session-name", default="ios-xtool-ipa-smoke")
    ap.add_argument("--keep-app", action="store_true", help="Keep uploaded .ipa on BrowserStack after run")
    ap.add_argument(
        "--allow-missing-credentials",
        action="store_true",
        help="Exit 0 with skipped receipt when BROWSERSTACK_USERNAME/ACCESS_KEY are absent (forks)",
    )
    args = ap.parse_args(argv)

    username = (os.environ.get("BROWSERSTACK_USERNAME") or "").strip()
    access_key = (os.environ.get("BROWSERSTACK_ACCESS_KEY") or "").strip()
    if not username or not access_key:
        receipt = {
            "ok": bool(args.allow_missing_credentials),
            "skipped": True,
            "reason": "BROWSERSTACK_CREDENTIALS_NOT_CONFIGURED",
        }
        print(json.dumps(receipt, sort_keys=True))
        return 0 if args.allow_missing_credentials else 2

    auth_header = _make_auth_header(username, access_key)
    try:
        receipt = run_browserstack_ios_smoke(
            args.ipa,
            username=username,
            access_key=access_key,
            preferred_device=args.device,
            preferred_os_version=args.os_version,
            project_name=args.project_name,
            build_name=args.build_name,
            session_name=args.session_name,
            keep_app=bool(args.keep_app),
        )
    except Exception as exc:
        err_msg = str(exc)
        if _contains_any_secret(err_msg, username=username, access_key=access_key, auth_header=auth_header):
            print(
                f"[FAIL] BrowserStack iOS verification failed ({type(exc).__name__}): [REDACTED]",
                file=sys.stderr,
            )
        else:
            print(f"[FAIL] BrowserStack iOS verification failed ({type(exc).__name__}): {err_msg}", file=sys.stderr)
        return 1

    print(json.dumps(receipt, sort_keys=True))
    print(
        f"[PASS] Verified {args.ipa.name} on real BrowserStack {receipt['device']} "
        f"(iOS {receipt['os_version']}, session={receipt['session_id']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
