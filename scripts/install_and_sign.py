#!/usr/bin/env python3
"""Cross-platform interactive Chaos Terminal companion + signed APK / xtool iOS IPA setup (#337).

Zero external dependencies (Python 3.10+ stdlib only). Supports Linux, macOS, Windows, and WSL2.
Choices:
  [1] Companion Server
  [2] Signed Android APK
  [3] Signed iOS IPA (UI Preview)
  [4] Companion + APK
  [5] All
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

REPO_SLUG = "AutomatestHQ/chaos-terminal"
GITHUB_API_RELEASES = f"https://api.github.com/repos/{REPO_SLUG}/releases"
ALLOWED_DOWNLOAD_HOSTS = frozenset(
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
MAX_METADATA_BYTES = 2 * 1024 * 1024
MAX_SUMS_BYTES = 256 * 1024
MAX_ASSET_BYTES = 256 * 1024 * 1024
REPO_ROOT = Path(__file__).resolve().parent.parent

CHOICE_LABELS: dict[str, str] = {
    "1": "Companion Server",
    "2": "Signed Android APK",
    "3": "Signed iOS IPA (UI Preview)",
    "4": "Companion + APK",
    "5": "All",
}
IOS_UI_PREVIEW_WARNING = (
    "WARNING: iOS client is currently UI Preview (no live daemon TLS 1.3 transport yet; "
    "see #418 pairing URI parity & #419 live transport epic)."
)
XTOOL_ERROR_20970_NOTE = (
    "Troubleshooting: if 'xtool auth' password sign-in fails with Apple error -20970, "
    "this is known upstream issue xtool-org/xtool#566 (https://github.com/xtool-org/xtool/issues/566)."
)
TARGET_TO_CHOICE: dict[str, str] = {
    "companion": "1",
    "apk": "2",
    "ipa": "3",
    "companion-apk": "4",
    "all": "5",
}
CHOICE_COMPONENTS: dict[str, tuple[str, ...]] = {
    "1": ("companion",),
    "2": ("apk",),
    "3": ("ipa",),
    "4": ("companion", "apk"),
    "5": ("companion", "apk", "ipa"),
}

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_HEX_SECRET_RE = re.compile(r"\b[0-9a-fA-F]{24,}\b")
_UDID_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{16}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(apple[_\s-]?id|email|account|user(?:name)?|dsid|team(?:[_\s-]?id)?|token|password|secret|udid|session|cookie|key[_\s-]?id|authorization|serial)\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?([^\s/\\]+)$")


def detect_platform(override: str = "auto") -> str:
    if override and override != "auto":
        normalized = override.strip().lower()
        if normalized not in ("linux", "macos", "windows", "wsl2"):
            raise ValueError(f"Unsupported platform override: {override!r}")
        return normalized
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "windows" or os.name == "nt":
        return "windows"
    rel = platform.release().lower()
    if "microsoft" in rel or os.environ.get("WSL_DISTRO_NAME"):
        return "wsl2"
    return "linux"


def redact_auth_status(raw_output: str) -> str:
    """Redact Bearer/Basic tokens, JWTs, emails, account/team IDs, UDIDs, and long hex digests."""
    if not raw_output:
        return "status=unknown"
    # Redact Bearer/Basic and JWTs BEFORE key=value matching so `Authorization: Bearer <opaque>` never leaks.
    text = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", raw_output)
    text = _JWT_RE.sub("[REDACTED_JWT]", text)
    text = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    text = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    text = _UDID_RE.sub("[REDACTED_UDID]", text)
    text = _HEX_SECRET_RE.sub("[REDACTED_HEX]", text)
    cleaned_lines = [line.strip() for line in text.splitlines() if line.strip()]
    return " | ".join(cleaned_lines[:4]) if cleaned_lines else "status=unknown"


def validate_https_download_url(url: str) -> str:
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError(f"Blocked URL containing control/whitespace characters: {url!r}")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Blocked non-HTTPS download URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Blocked URL containing userinfo: {url!r}")
    if parsed.port not in (None, 443):
        raise ValueError(f"Blocked URL using non-443 port: {url!r}")
    if parsed.hostname not in ALLOWED_DOWNLOAD_HOSTS:
        raise ValueError(f"Blocked untrusted download URL: {url!r}")
    return url


class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce HTTPS + ALLOWED_DOWNLOAD_HOSTS on every HTTP redirect hop."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_https_download_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _open_https_url(url: str, *, headers: dict[str, str] | None = None, timeout: int = 20) -> Any:
    validate_https_download_url(url)
    req = urllib.request.Request(url, headers=headers or {})
    opener = urllib.request.build_opener(_SafeHttpsRedirectHandler())
    return opener.open(req, timeout=timeout)


def _read_bounded(resp: Any, max_bytes: int, label: str) -> bytes:
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeded maximum allowed size ({max_bytes} bytes).")
    return data


def _stream_bounded(resp: Any, dest_path: Path, max_bytes: int) -> int:
    total = 0
    with dest_path.open("wb") as fh:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Download {dest_path.name} exceeded maximum allowed size ({max_bytes} bytes).")
            fh.write(chunk)
    return total


def parse_sha256sums(text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _SHA256_LINE_RE.match(line)
        if m:
            fname = m.group(2)
            digest = m.group(1).lower()
            if fname in sums:
                raise ValueError(f"Duplicate SHA256SUMS.txt entry rejected for {fname!r}")
            sums[fname] = digest
    return sums


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def verify_file_sha256(path: Path, expected_hex: str) -> str:
    actual = sha256_file(path)
    if actual != expected_hex.strip().lower():
        raise ValueError(
            f"SHA-256 mismatch for {path.name}: expected {expected_hex.lower()}, got {actual}"
        )
    return actual


def _default_which(tool: str) -> str | None:
    return shutil.which(tool)


def _default_run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 30,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _xtool_cmd_prefix(plat: str, which_fn: Callable[[str], str | None]) -> list[str] | None:
    if plat == "windows":
        wsl_bin = which_fn("wsl.exe") or which_fn("wsl")
        return [wsl_bin, "xtool"] if wsl_bin else None
    xtool_bin = which_fn("xtool")
    return [xtool_bin] if xtool_bin else None


def inspect_toolchain(
    plat: str,
    *,
    include_ipa: bool = True,
    which_fn: Callable[[str], str | None] = _default_which,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] = _default_run,
) -> dict[str, Any]:
    java_bin = which_fn("java")
    xtool_prefix = _xtool_cmd_prefix(plat, which_fn)
    adb_bin = which_fn("adb")
    zip_bin = which_fn("zip")
    unzip_bin = which_fn("unzip")
    wsl_bin = which_fn("wsl.exe") or which_fn("wsl")

    usb_bridge_tool = {
        "linux": "usbmuxd",
        "wsl2": "usbmuxd",
        "windows": "usbipd",
        "macos": "xcrun",
    }[plat]
    usb_bridge_bin = which_fn(usb_bridge_tool)

    xtool_present = False
    if plat == "windows":
        if include_ipa and wsl_bin:
            try:
                probe = run_fn([wsl_bin, "which", "xtool"], timeout=10)
                xtool_present = probe.returncode == 0
            except Exception:
                xtool_present = False
    else:
        xtool_present = bool(xtool_prefix)

    xtool_auth_redacted = "skipped"
    xtool_devices_summary = "skipped"
    if include_ipa and xtool_prefix and xtool_present:
        try:
            auth_proc = run_fn([*xtool_prefix, "auth", "status"], timeout=15)
            combined = (auth_proc.stdout or "") + "\n" + (auth_proc.stderr or "")
            xtool_auth_redacted = redact_auth_status(combined)
        except Exception as exc:
            xtool_auth_redacted = f"unavailable ({exc.__class__.__name__})"
        try:
            # Always pass --no-wait so non-interactive/headless invocations never hang.
            dev_proc = run_fn([*xtool_prefix, "devices", "--no-wait"], timeout=15)
            dev_combined = (dev_proc.stdout or "") + "\n" + (dev_proc.stderr or "")
            xtool_devices_summary = redact_auth_status(dev_combined)
        except Exception as exc:
            xtool_devices_summary = f"unavailable ({exc.__class__.__name__})"

    return {
        "platform": plat,
        "java": bool(java_bin),
        "xtool": xtool_present,
        "wsl": bool(wsl_bin),
        "adb": bool(adb_bin),
        "zip": bool(zip_bin),
        "unzip": bool(unzip_bin),
        "usb_bridge_tool": usb_bridge_tool,
        "usb_bridge_present": bool(usb_bridge_bin),
        "xtool_auth_status": xtool_auth_redacted,
        "xtool_devices_status": xtool_devices_summary,
    }


def _platform_usb_guidance(plat: str) -> list[str]:
    if plat == "linux":
        return [
            "Ensure usbmuxd is installed and active (sudo apt install -y usbmuxd zip unzip && sudo systemctl enable --now usbmuxd).",
            "Install xtool 1.27.0 AppImage (no proprietary Xcode.xip needed for installing prebuilt release .ipa).",
        ]
    if plat in ("windows", "wsl2"):
        return [
            "Install usbipd-win on Windows (winget install dorssel.usbipd-win) and attach your iPhone to WSL2 via 'usbipd attach --wsl --busid <BUSID>'.",
            "Inside WSL2, run usbmuxd (or set USBMUXD_SOCKET_ADDRESS) and install xtool 1.27.0 Linux AppImage (no Xcode.xip needed for .ipa install).",
        ]
    return [
        "macOS includes native usbmuxd. Install xtool via 'brew install --cask xtool-org/tap/xtool' (or xtool.app.zip).",
        "Xcode Command Line Tools / Xcode is only required if building .ipa from source ('xtool dev build -c release --ipa').",
    ]


def build_execution_plan(
    *,
    choice: str,
    plat: str,
    mode: str,
    release_tag: str,
    build_from_source: bool,
    daemon_jar: Path | None,
    apk_path: Path | None,
    ipa_path: Path | None,
    keystore_path: Path | None,
    toolchain: dict[str, Any],
) -> dict[str, Any]:
    if choice not in CHOICE_COMPONENTS:
        raise ValueError(f"Invalid choice {choice!r}; expected one of 1..5.")
    components = CHOICE_COMPONENTS[choice]
    steps: list[dict[str, Any]] = []
    guidance: list[str] = []

    if not toolchain.get("java") and ("companion" in components or ("apk" in components and build_from_source)):
        guidance.append(
            "Install Temurin JDK 21 (or JDK 17+) and export JAVA_HOME before running the daemon or local APK build."
        )

    if "companion" in components:
        install_cmd = [
            sys.executable,
            str(REPO_ROOT / "scripts" / "install_autostart.py"),
            "install",
            "--mode",
            mode,
        ]
        if daemon_jar is not None:
            install_cmd.extend(["--daemon-jar", str(daemon_jar)])
        autostart_backend = {
            "linux": "systemd --user (chaos-terminal.service)",
            "wsl2": "systemd --user (chaos-terminal.service)",
            "macos": "LaunchAgents (org.automatest.chaos-terminal.plist)",
            "windows": "Task Scheduler (schtasks ChaosTerminalDaemon)",
        }[plat]
        steps.append(
            {
                "component": "companion",
                "summary": f"Stage daemon JAR & configure {autostart_backend}",
                "command": install_cmd,
                "release_asset_pattern": "chaos-terminal-v*-daemon.jar",
                "verify_sha256": daemon_jar is None and not build_from_source,
            }
        )

    if "apk" in components:
        if keystore_path is None:
            guidance.append(
                "Back up your persistent Android release signing keystore (~/.config/chaos-terminal/.chaosterm-secrets/android-release-signing.p12) so upgrades remain zero-relogin."
            )
        step_env: dict[str, str] = {}
        if build_from_source:
            apk_cmd = ["bash", str(REPO_ROOT / "android-app" / "build-apk.sh"), "--run-jvm-tests"]
            if keystore_path is None:
                apk_cmd.append("--ephemeral-debug-keystore")
            else:
                step_env["CHAOSTERM_RELEASE_STORE_FILE"] = str(keystore_path)
        else:
            apk_cmd = ["adb", "install", "-r", str(apk_path or "<verified-release-apk>")]
        apk_step: dict[str, Any] = {
            "component": "apk",
            "summary": "Build or download SHA-256-verified Android APK and prepare signed install",
            "command": apk_cmd,
            "release_asset_pattern": "chaos-terminal-v*-android-*.apk",
            "verify_sha256": apk_path is None and not build_from_source,
        }
        if step_env:
            apk_step["env_overrides"] = step_env
        steps.append(apk_step)

    if "ipa" in components:
        guidance.append(IOS_UI_PREVIEW_WARNING)
        guidance.extend(_platform_usb_guidance(plat))
        guidance.append(XTOOL_ERROR_20970_NOTE)
        xtool_exec = ["wsl.exe", "xtool"] if plat == "windows" else ["xtool"]
        if plat == "windows" and not toolchain.get("wsl"):
            guidance.append("Install WSL2 (wsl --install) and run xtool inside WSL2; native Windows xtool binary does not exist.")
        elif not toolchain.get("xtool"):
            guidance.append("Install xtool (https://github.com/xtool-org/xtool/releases/tag/1.27.0) and add it to PATH.")
        steps.append(
            {
                "component": "ipa_preflight",
                "summary": "Inspect Apple Developer Services auth status (redacted) & connected iOS devices (--no-wait)",
                "commands": [
                    [*xtool_exec, "auth", "status"],
                    [*xtool_exec, "devices", "--no-wait"],
                ],
                "requires_wsl": plat == "windows",
            }
        )
        if build_from_source and plat == "macos":
            ipa_cmd = ["xtool", "dev", "build", "-c", "release", "--ipa"]
            ipa_summary = "Build unsigned CalVer iOS .ipa via xtool on macOS"
        else:
            ipa_cmd = [*xtool_exec, "install", str(ipa_path or "<verified-release-ios-unsigned.ipa>")]
            ipa_summary = (
                "Download SHA-256-verified unsigned release .ipa and sign/install via WSL2 xtool"
                if plat == "windows"
                else "Download SHA-256-verified unsigned release .ipa and sign/install via xtool"
            )
        steps.append(
            {
                "component": "ipa",
                "summary": ipa_summary,
                "command": ipa_cmd,
                "release_asset_pattern": "chaos-terminal-v*-ios-unsigned.ipa",
                "verify_sha256": ipa_path is None and not (build_from_source and plat == "macos"),
                "requires_wsl": plat == "windows",
            }
        )

    return {
        "schema_version": 1,
        "choice": choice,
        "choice_label": CHOICE_LABELS[choice],
        "platform": plat,
        "mode": mode,
        "release_tag": release_tag,
        "components": list(components),
        "toolchain": toolchain,
        "guidance": guidance,
        "steps": steps,
    }


def fetch_release_metadata(release_tag: str) -> dict[str, Any]:
    if release_tag == "latest":
        url = f"{GITHUB_API_RELEASES}/latest"
    else:
        safe_tag = urllib.parse.quote(release_tag, safe="")
        url = f"{GITHUB_API_RELEASES}/tags/{safe_tag}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "chaos-terminal-installer/1.0",
    }
    with _open_https_url(url, headers=headers, timeout=20) as resp:
        raw = _read_bounded(resp, MAX_METADATA_BYTES, "GitHub release metadata")
        return json.loads(raw.decode("utf-8"))


def select_release_asset(assets: list[dict[str, Any]], suffixes: tuple[str, ...]) -> dict[str, Any]:
    for suffix in suffixes:
        matches = sorted(
            (a for a in assets if str(a.get("name", "")).endswith(suffix)),
            key=lambda a: str(a.get("name", "")),
        )
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            names = [str(m.get("name", "")) for m in matches]
            raise RuntimeError(f"Ambiguous release assets matching {suffix!r}: {names}")
    raise RuntimeError(f"Release is missing asset matching any of {suffixes!r}.")


def download_verified_asset(
    release_meta: dict[str, Any],
    *,
    suffixes: tuple[str, ...],
    dest_dir: Path,
) -> Path:
    assets = release_meta.get("assets") or []
    sums_asset = next((a for a in assets if a.get("name") == "SHA256SUMS.txt"), None)
    if not sums_asset:
        raise RuntimeError("Release is missing SHA256SUMS.txt; refusing unverified download.")
    target_asset = select_release_asset(assets, suffixes)

    raw_name = str(target_asset.get("name", ""))
    if not raw_name or "/" in raw_name or "\\" in raw_name or ".." in raw_name or Path(raw_name).name != raw_name:
        raise ValueError(f"Unsafe release asset filename rejected: {raw_name!r}")

    sums_url = validate_https_download_url(str(sums_asset["browser_download_url"]))
    target_url = validate_https_download_url(str(target_asset["browser_download_url"]))

    with _open_https_url(sums_url, timeout=20) as resp:
        sums_map = parse_sha256sums(_read_bounded(resp, MAX_SUMS_BYTES, "SHA256SUMS.txt").decode("utf-8"))
    if raw_name not in sums_map:
        raise RuntimeError(f"SHA256SUMS.txt does not list {raw_name!r}; refusing unverified asset.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    out_path = dest_dir / raw_name
    try:
        with _open_https_url(target_url, timeout=60) as resp:
            _stream_bounded(resp, out_path, MAX_ASSET_BYTES)
        verify_file_sha256(out_path, sums_map[raw_name])
    except Exception:
        out_path.unlink(missing_ok=True)
        raise
    return out_path


def prompt_interactive_choice(
    input_fn: Callable[[str], str] = input,
    out_stream: Any = sys.stdout,
) -> str:
    print("\nChaos Terminal - Cross-OS Companion & Mobile Installer", file=out_stream)
    for key in ("1", "2", "3", "4", "5"):
        print(f"  [{key}] {CHOICE_LABELS[key]}", file=out_stream)
    raw = input_fn("Select an option [1-5]: ").strip()
    if raw in CHOICE_LABELS:
        return raw
    raise ValueError(f"Invalid menu selection {raw!r}; expected 1, 2, 3, 4, or 5.")


def execute_plan(
    plan: dict[str, Any],
    *,
    dry_run: bool,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] = _default_run,
    release_fetcher: Callable[[str], dict[str, Any]] = fetch_release_metadata,
    downloader: Callable[..., Path] = download_verified_asset,
) -> dict[str, Any]:
    if dry_run:
        return {"status": "dry_run", "plan": plan, "executed": []}

    executed: list[dict[str, Any]] = []
    release_cache: dict[str, Any] | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="chaos-terminal-install-") as tmp_dir:
            stage_dir = Path(tmp_dir)
            for step in plan["steps"]:
                comp = step["component"]
                if step.get("requires_wsl") and not plan["toolchain"].get("wsl"):
                    return {
                        "status": "failed",
                        "failed_component": comp,
                        "error": "WSL2 (wsl.exe) is required to run xtool from Windows. Install WSL2 + usbipd-win or run inside WSL2.",
                        "plan": plan,
                        "executed": executed,
                    }
                if comp == "ipa_preflight":
                    for cmd in step["commands"]:
                        proc = run_fn(cmd, timeout=20)
                        executed.append(
                            {
                                "component": comp,
                                "command": cmd,
                                "returncode": proc.returncode,
                                "output": redact_auth_status((proc.stdout or "") + "\n" + (proc.stderr or "")),
                            }
                        )
                    continue

                cmd = list(step["command"])
                if step.get("verify_sha256"):
                    if release_cache is None:
                        release_cache = release_fetcher(plan["release_tag"])
                    suffix_map = {
                        "companion": ("-daemon.jar",),
                        "apk": ("-android-release-signed.apk", "-android-template-debug-signed.apk", ".apk"),
                        "ipa": ("-ios-unsigned.ipa",),
                    }
                    downloaded = downloader(release_cache, suffixes=suffix_map[comp], dest_dir=stage_dir)
                    if comp == "companion":
                        cmd.extend(["--daemon-jar", str(downloaded.resolve())])
                    else:
                        cmd[-1] = str(downloaded.resolve())
                elif comp in ("apk", "ipa") and cmd[-1] not in ("<verified-release-apk>", "<verified-release-ios-unsigned.ipa>") and not (comp == "ipa" and cmd[:2] == ["xtool", "dev"]):
                    cmd[-1] = str(Path(cmd[-1]).expanduser().resolve())

                if comp == "ipa" and step.get("requires_wsl") and len(cmd) >= 4 and cmd[:3] == ["wsl.exe", "xtool", "install"]:
                    conv_proc = run_fn(["wsl.exe", "wslpath", "-a", "-u", cmd[-1]], timeout=15)
                    wsl_posix = (conv_proc.stdout or "").strip()
                    if conv_proc.returncode != 0 or not wsl_posix.startswith("/"):
                        return {
                            "status": "failed",
                            "failed_component": comp,
                            "error": "Failed to convert Windows IPA path to WSL2 POSIX path via 'wsl.exe wslpath -a -u'.",
                            "plan": plan,
                            "executed": executed,
                        }
                    cmd[-1] = wsl_posix

                cwd = (
                    REPO_ROOT / "apple-client" / "CaliberTerminalKit"
                    if (comp == "ipa" and cmd[:2] == ["xtool", "dev"])
                    else REPO_ROOT
                )
                step_env: dict[str, str] | None = None
                if step.get("env_overrides"):
                    step_env = dict(os.environ)
                    step_env.update(step["env_overrides"])
                proc = run_fn(cmd, cwd=cwd, timeout=600, env=step_env) if step_env else run_fn(cmd, cwd=cwd, timeout=600)
                executed.append(
                    {
                        "component": comp,
                        "command": cmd,
                        "returncode": proc.returncode,
                        "output": redact_auth_status((proc.stdout or "") + "\n" + (proc.stderr or "")),
                    }
                )
                if proc.returncode != 0:
                    return {
                        "status": "failed",
                        "failed_component": comp,
                        "error": f"Step {comp} exited with code {proc.returncode}",
                        "plan": plan,
                        "executed": executed,
                    }
    except (OSError, urllib.error.URLError, RuntimeError, ValueError) as exc:
        return {
            "status": "failed",
            "error": redact_auth_status(f"{exc.__class__.__name__}: {exc}"),
            "plan": plan,
            "executed": executed,
        }

    return {"status": "ok", "plan": plan, "executed": executed}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Cross-OS Chaos Terminal companion server + signed Android APK / xtool iOS IPA installer."
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--choice", choices=tuple(CHOICE_LABELS.keys()), help="Menu choice 1..5.")
    group.add_argument("--target", choices=tuple(TARGET_TO_CHOICE.keys()), help="Named target.")
    parser.add_argument("--non-interactive", action="store_true", help="Never prompt stdin; require --choice or --target.")
    parser.add_argument("--dry-run", action="store_true", help="Print resolved cross-OS plan without mutating the host.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON summary.")
    parser.add_argument(
        "--platform",
        choices=("auto", "linux", "macos", "windows", "wsl2"),
        default="auto",
        help="Target OS platform (default: auto-detected).",
    )
    parser.add_argument("--mode", choices=("internet-tunnel", "lan-only"), default="internet-tunnel")
    parser.add_argument("--release-tag", default="latest", help="GitHub Release tag (default: latest).")
    parser.add_argument("--build-from-source", action="store_true", help="Build artifacts locally instead of downloading.")
    parser.add_argument("--daemon-jar", type=Path, default=None)
    parser.add_argument("--apk-path", type=Path, default=None)
    parser.add_argument("--ipa-path", type=Path, default=None)
    parser.add_argument("--keystore", type=Path, default=None)
    return parser.parse_args(argv)


def main(
    argv: list[str] | None = None,
    *,
    input_fn: Callable[[str], str] = input,
    which_fn: Callable[[str], str | None] = _default_which,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] = _default_run,
) -> int:
    args = parse_args(argv)
    plat = detect_platform(args.platform)
    choice = args.choice or (TARGET_TO_CHOICE[args.target] if args.target else None)
    if choice is None:
        if args.non_interactive:
            print("[install-and-sign] ERROR: --non-interactive requires --choice (1..5) or --target.", file=sys.stderr)
            return 2
        try:
            choice = prompt_interactive_choice(
                input_fn=input_fn,
                out_stream=sys.stderr if args.json else sys.stdout,
            )
        except (EOFError, KeyboardInterrupt, ValueError) as exc:
            print(f"[install-and-sign] ERROR: {exc}", file=sys.stderr)
            return 2

    include_ipa = "ipa" in CHOICE_COMPONENTS[choice]
    toolchain = inspect_toolchain(plat, include_ipa=include_ipa, which_fn=which_fn, run_fn=run_fn)
    plan = build_execution_plan(
        choice=choice,
        plat=plat,
        mode=args.mode,
        release_tag=args.release_tag,
        build_from_source=args.build_from_source,
        daemon_jar=args.daemon_jar,
        apk_path=args.apk_path,
        ipa_path=args.ipa_path,
        keystore_path=args.keystore,
        toolchain=toolchain,
    )
    result = execute_plan(plan, dry_run=args.dry_run, run_fn=run_fn)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"[install-and-sign] status={result['status']} platform={plat} choice=[{choice}] {CHOICE_LABELS[choice]}")
        if choice in ("3", "5"):
            print(f"[install-and-sign] {IOS_UI_PREVIEW_WARNING}")
        for idx, step in enumerate(plan["steps"], start=1):
            print(f"  {idx}. [{step['component']}] {step['summary']}")
        if result.get("error"):
            print(f"ERROR: {result['error']}", file=sys.stderr)
        if plan["guidance"]:
            print("Guidance:")
            for tip in plan["guidance"]:
                print(f"  - {tip}")
    return 0 if result["status"] in ("ok", "dry_run") else 1


if __name__ == "__main__":
    raise SystemExit(main())
