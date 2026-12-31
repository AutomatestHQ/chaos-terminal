#!/usr/bin/env python3
"""
install_autostart.py — Cross-OS User-Level Workstation Autostart Manager for ChaosTerminal.

Manages unprivileged per-user login autostart across:
  - Linux   : `systemd --user` (`~/.config/systemd/user/chaos-terminal.service`, `UMask=0077`,
              `KillMode=process`, `ExecStartPre=... --doctor --quiet --offline`; kernel
              `PR_SET_NO_NEW_PRIVS` is delegated per-session to `HostSudoSupport` when
              `allowSudo == false` so opt-in `Allow sudo` tabs work without restarting `systemd`)
  - macOS   : `LaunchAgents` (`~/Library/LaunchAgents/org.automatest.chaos-terminal.plist`,
              `Umask=63` [0077], Homebrew `/opt/homebrew/bin:/usr/local/bin` PATH, and clean
              migration from legacy LaunchAgent labels)
  - Windows : `.cmd` launcher (`ChaosTerminalDaemon.cmd`) + `schtasks` (`ChaosTerminalDaemon`,
              `/SC ONLOGON /RL LIMITED`, NTFS-safe without POSIX-only `chmod`/`systemctl` assumptions)

Stages the daemon JAR atomically into a persistent user directory by default
(`$HOME/chaos-terminal-bin/chaos-terminal-daemon.jar` on Linux/macOS,
`%LOCALAPPDATA%\\ChaosTerminal\\bin\\chaos-terminal-daemon.jar` on Windows) so deleting
temporary `/tmp/...` upgrade bundles never leaves autostart units pointing at a removed JAR.

Zero external pip dependencies (Python 3.10+ stdlib only). Writes all service definitions
atomically under `umask 077` (`0600` files on POSIX, `fsync` + `os.replace`) and passes secrets
strictly via `0600` file paths (`--config`, `--cloudflared-token-file`) — zero CLI-argv secrets
(CWE-214, RETRO-CARBON-16).
"""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import fnmatch
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import secrets
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time
from typing import Callable, Iterator
import zipfile

SYSTEMD_SERVICE_NAME = "chaos-terminal.service"
KILLMODE_DROPIN_FILENAME = "killmode.conf"
KILLMODE_DROPIN_CONTENT = b"[Service]\nKillMode=process\n"
LEGACY_SYSTEMD_SERVICE_NAMES: tuple[str, ...] = ("chaos-pocket-terminal.service",)
LEGACY_SYSTEMD_SERVICE_GLOBS: tuple[str, ...] = ("*-pocket-term*.service",)

LAUNCHD_LABEL = "org.automatest.chaos-terminal"
LEGACY_LAUNCHD_LABELS: tuple[str, ...] = (
    "io.shafthq.chaosterm.daemon",
    "io.shafthq.chaos-pocket-terminal.daemon",
)
MACOS_DEFAULT_LAUNCHD_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

WINDOWS_TASK_NAME = "ChaosTerminalDaemon"
LEGACY_WINDOWS_TASK_NAMES: tuple[str, ...] = ("ChaosPocketTerminalDaemon",)

PERSISTENT_JAR_FILENAME = "chaos-terminal-daemon.jar"
DESKTOP_HOOK_FILENAME = "desktop-terminal-hook.sh"

CANONICAL_BASHRC_HOOK_PATH_EXPR = '"$HOME/.config/chaos-terminal/desktop-terminal-hook.sh"'
CANONICAL_BASHRC_HOOK_LINE = (
    f"[ -f {CANONICAL_BASHRC_HOOK_PATH_EXPR} ] && . {CANONICAL_BASHRC_HOOK_PATH_EXPR}"
)

_UNSAFE_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_BASHRC_HOOK_TOKEN_RE = re.compile(
    r'"[^"\n]*/desktop-terminal-hook\.sh"'
    r"|'[^'\n]*/desktop-terminal-hook\.sh'"
    r"|(?<![\"'\w])(?:~|\$HOME|\$\{HOME\}|/[^\s\"';&|)\]]+)/[^\s\"';&|)\]]*desktop-terminal-hook\.sh"
)


@contextmanager
def _private_umask() -> Iterator[None]:
    if os.name == "nt":
        yield
        return
    prev = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(prev)


def _apply_windows_owner_only_acl(target: Path) -> None:
    """Best-effort Windows owner-only NTFS ACL hardening via `icacls` (fixed-argv, zero shell=True)."""
    if os.name != "nt" and platform.system().lower() != "windows":
        return
    icacls_bin = shutil.which("icacls")
    whoami_bin = shutil.which("whoami")
    if not icacls_bin or not whoami_bin:
        return
    try:
        who = subprocess.run([whoami_bin], capture_output=True, text=True, check=False, timeout=5.0)
        principal = (who.stdout or "").strip()
        if who.returncode != 0 or not principal or _UNSAFE_CTRL_RE.search(principal):
            return
        is_dir = target.is_dir()
        grant = f"{principal}:(OI)(CI)(F)" if is_dir else f"{principal}:(F)"
        acl = subprocess.run(
            [icacls_bin, str(target), "/inheritance:r", "/grant:r", grant],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
        if acl.returncode != 0:
            kind = "directory" if is_dir else "file"
            print(
                f"[warn] icacls returned exit code {acl.returncode} while hardening {kind}",
                file=sys.stderr,
            )
    except (OSError, subprocess.TimeoutExpired):
        pass


def _mkdir_private_parents(path: Path) -> None:
    missing: list[Path] = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if missing:
        for created in reversed(missing):
            _apply_owner_only_chmod(created, 0o700)
    else:
        _apply_owner_only_chmod(path, 0o700)


def _fsync_parent_dir(parent: Path) -> None:
    if os.name == "nt" or platform.system().lower() == "windows" or not hasattr(os, "O_DIRECTORY"):
        return
    try:
        dir_fd = os.open(str(parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def ensure_private_dir(path: Path) -> Path:
    if path.is_symlink():
        raise RuntimeError(f"Refusing to use symlinked directory: {path}")
    with _private_umask():
        _mkdir_private_parents(path)
    return path


def _owner_only_file_mode(mode: int) -> int:
    owner_bits = int(mode) & 0o700
    return 0o700 if (owner_bits & 0o100) else 0o600


def _apply_owner_only_chmod(target: Path, mode: int) -> None:
    if os.name == "nt":
        _apply_windows_owner_only_acl(target)
        return
    safe_mode = _owner_only_file_mode(mode)
    try:
        if safe_mode == 0o700:
            os.chmod(target, 0o700)
        else:
            os.chmod(target, 0o600)
    except OSError:
        pass


def normalize_cli_path(raw: Path, *, is_windows_host: bool | None = None) -> Path:
    win_host = (os.name == "nt") if is_windows_host is None else is_windows_host
    s_posix = str(raw).replace("\\", "/")
    if (
        win_host
        and len(s_posix) >= 3
        and s_posix[0] == "/"
        and s_posix[1].isalpha()
        and s_posix[2] == "/"
    ):
        return Path(f"{s_posix[1].upper()}:/{s_posix[3:]}")
    return raw


def atomic_write_mode_bytes(path: Path, payload: bytes, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlinked file: {path}")
    parent = path.parent
    if parent.is_symlink():
        raise RuntimeError(f"Refusing to write inside symlinked parent directory: {parent}")

    with _private_umask():
        if not parent.exists():
            _mkdir_private_parents(parent)
        tmp_path = parent / f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        if hasattr(os, "O_BINARY"):
            open_flags |= getattr(os, "O_BINARY")
        fd = os.open(str(tmp_path), open_flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            _apply_owner_only_chmod(tmp_path, mode)
            os.replace(tmp_path, path)
            _apply_owner_only_chmod(path, mode)
            _fsync_parent_dir(parent)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise


def atomic_write_private_bytes(path: Path, payload: bytes) -> None:
    atomic_write_mode_bytes(path, payload, mode=0o600)


def atomic_copy_file(source: Path, destination: Path, mode: int = 0o600) -> Path:
    if source.is_symlink():
        raise RuntimeError(f"Refusing to copy symlinked source file: {source}")
    if not source.is_file():
        raise RuntimeError(f"Source file does not exist: {source}")
    if destination.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlinked destination file: {destination}")

    ensure_private_dir(destination.parent)
    if destination.exists():
        try:
            if os.path.samefile(source, destination):
                _apply_owner_only_chmod(destination, mode)
                return destination.resolve()
        except OSError:
            pass

    with _private_umask():
        tmp_path = destination.parent / f".{destination.name}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        if hasattr(os, "O_BINARY"):
            open_flags |= getattr(os, "O_BINARY")
        fd = os.open(str(tmp_path), open_flags, 0o600)
        try:
            with source.open("rb") as src_fh, os.fdopen(fd, "wb") as dst_fh:
                shutil.copyfileobj(src_fh, dst_fh, length=65536)
                dst_fh.flush()
                os.fsync(dst_fh.fileno())
            _apply_owner_only_chmod(tmp_path, mode)
            os.replace(tmp_path, destination)
            _apply_owner_only_chmod(destination, mode)
            _fsync_parent_dir(destination.parent)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    return destination.resolve()


def detect_target_os(override: str = "auto") -> str:
    if override and override != "auto":
        normalized = override.strip().lower()
        if normalized not in ("linux", "darwin", "windows"):
            raise ValueError(f"Unsupported --os {override!r}; expected auto, linux, darwin, or windows.")
        return normalized
    sys_name = platform.system().lower()
    if sys_name in ("linux", "darwin", "windows"):
        return sys_name
    raise RuntimeError(f"Unsupported host OS {platform.system()!r}.")


def resolve_java_binary(explicit_java: Path | None = None) -> Path:
    if explicit_java is not None:
        return explicit_java.expanduser().resolve()
    java_home = os.environ.get("JAVA_HOME", "").strip()
    exe_name = "java.exe" if platform.system().lower() == "windows" else "java"
    if java_home:
        candidate = Path(java_home) / "bin" / exe_name
        if candidate.is_file():
            return candidate.resolve()
    which_java = shutil.which("java")
    if which_java:
        return Path(which_java).resolve()
    raise RuntimeError("Could not locate `java` on PATH or JAVA_HOME/bin; pass --java-bin explicitly.")


def resolve_default_daemon_jar(repo_root: Path) -> Path:
    candidates = [
        repo_root / "chaos-server" / "target" / PERSISTENT_JAR_FILENAME,
        repo_root / PERSISTENT_JAR_FILENAME,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return candidates[0].resolve()


def resolve_config_base_dir(home_dir: Path | None = None) -> Path:
    home = (home_dir or Path.home()).expanduser().resolve()
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    return Path(xdg).expanduser().resolve() if (xdg and home_dir is None) else (home / ".config")


def resolve_persistent_jar_path(target_os: str, home_dir: Path | None = None) -> Path:
    home = (home_dir or Path.home()).expanduser().resolve()
    if target_os in ("linux", "darwin"):
        return home / "chaos-terminal-bin" / PERSISTENT_JAR_FILENAME
    if target_os == "windows":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        base = (
            Path(local_app_data).expanduser().resolve()
            if (local_app_data and home_dir is None)
            else (home / "AppData" / "Local")
        )
        return base / "ChaosTerminal" / "bin" / PERSISTENT_JAR_FILENAME
    raise ValueError(f"Unsupported OS {target_os!r}")


def stage_persistent_daemon_jar(
    source_jar: Path,
    target_os: str,
    home_dir: Path | None = None,
) -> Path:
    dest_jar = resolve_persistent_jar_path(target_os, home_dir=home_dir)
    return atomic_copy_file(source_jar, dest_jar, mode=0o600)


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_daemon_jar_integrity(
    jar_path: Path,
    *,
    expected_sha256: str | None = None,
    signature_path: Path | None = None,
    public_key_path: Path | None = None,
    openssl_bin: str | None = None,
) -> str:
    """Verify JAR structure, SHA-256 digest, and optional detached signature before swapping (RDW7-CT-E1)."""
    if jar_path.is_symlink() or not jar_path.is_file():
        raise RuntimeError(f"Candidate daemon JAR must be a regular non-symlinked file: {jar_path}")
    if not zipfile.is_zipfile(jar_path):
        raise RuntimeError(f"Candidate daemon JAR is not a valid ZIP/JAR archive: {jar_path}")
    with zipfile.ZipFile(jar_path, "r") as zf:
        if "META-INF/MANIFEST.MF" not in zf.namelist():
            raise RuntimeError(f"Candidate daemon JAR missing META-INF/MANIFEST.MF: {jar_path}")

    actual_sha256 = compute_file_sha256(jar_path)
    if expected_sha256 is not None:
        norm_expected = expected_sha256.strip().lower()
        if not _SHA256_HEX_RE.fullmatch(norm_expected):
            raise RuntimeError("expected_sha256 must be a 64-character lowercase hex digest")
        if not hmac.compare_digest(actual_sha256, norm_expected):
            raise RuntimeError(
                f"Candidate daemon JAR SHA-256 mismatch: expected {norm_expected}, got {actual_sha256}"
            )

    if signature_path is not None or public_key_path is not None:
        if signature_path is None or public_key_path is None:
            raise RuntimeError("Both signature_path and public_key_path are required for detached JAR verification")
        if signature_path.is_symlink() or not signature_path.is_file():
            raise RuntimeError(f"JAR signature must be a regular non-symlinked file: {signature_path}")
        if public_key_path.is_symlink() or not public_key_path.is_file():
            raise RuntimeError(f"JAR public key must be a regular non-symlinked file: {public_key_path}")
        exe = openssl_bin or shutil.which("openssl")
        if not exe:
            raise RuntimeError("openssl binary not found for detached JAR signature verification")
        proc = subprocess.run(
            [exe, "dgst", "-sha256", "-verify", str(public_key_path), "-signature", str(signature_path), str(jar_path)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise RuntimeError(f"Detached JAR signature verification failed: {detail or proc.returncode}")

    return actual_sha256


def probe_daemon_readiness(
    *,
    java_bin: Path,
    daemon_jar: Path,
    config_file: Path | None = None,
    daemon_props: Path | None = None,
    port: int | None = 9443,
    probe_port: bool = False,
    probe_host: str = "127.0.0.1",
    timeout_seconds: float = 5.0,
    expected_version: str | None = None,
    expected_server_spki_sha256: str | None = None,
    poll_interval_seconds: float = 0.15,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    socket_connector: Callable[..., object] = socket.create_connection,
) -> tuple[bool, str]:
    """Probe `--status-json` (and optional loopback port readiness) within one bounded timeout (CE-CMD-BOUND-001)."""
    bounded_timeout = max(0.1, float(timeout_seconds))
    deadline = time.monotonic() + bounded_timeout
    argv: list[str] = [str(java_bin), "-jar", str(daemon_jar), "--status-json"]
    if config_file is not None:
        argv.extend(["--config", str(config_file)])
    if daemon_props is not None:
        argv.extend(["--daemon-props", str(daemon_props)])
    try:
        remaining = max(0.1, deadline - time.monotonic())
        proc = runner(
            argv,
            capture_output=True,
            text=True,
            timeout=remaining,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"status-json probe error: {exc}"

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        return False, f"--status-json exited {proc.returncode}" + (f": {detail}" if detail else "")

    raw_out = (proc.stdout or "").strip()
    if not raw_out:
        return False, "--status-json returned empty output"
    try:
        payload = json.loads(raw_out)
    except json.JSONDecodeError as exc:
        return False, f"--status-json emitted invalid JSON: {exc}"
    if not isinstance(payload, dict):
        return False, "--status-json must return a JSON object"
    if (
        payload.get("healthy") is False
        or payload.get("ok") is False
        or str(payload.get("status", "")).lower()
        in ("error", "unhealthy", "failed", "config_error", "unavailable", "degraded")
    ):
        return False, f"--status-json reported unhealthy state: {payload}"

    if expected_version is not None:
        actual_ver = str(payload.get("version", "")).strip()
        if actual_ver != expected_version.strip():
            return False, f"--status-json version mismatch: expected {expected_version!r}, got {actual_ver!r}"

    if expected_server_spki_sha256 is not None:
        norm_expected_spki = expected_server_spki_sha256.strip().lower()
        actual_prefix = str(payload.get("serverSpkiPinPrefix", "")).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{16,64}", actual_prefix):
            return False, "missing or invalid serverSpkiPinPrefix in --status-json"
        if not hmac.compare_digest(actual_prefix, norm_expected_spki[: len(actual_prefix)]):
            return False, "serverSpkiPinPrefix mismatch in --status-json"

    if probe_port and port is not None:
        last_err: OSError | None = None
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                return False, f"readiness port {probe_host}:{port} unreachable within {bounded_timeout:.2f}s: {last_err}"
            try:
                conn = socket_connector((probe_host, int(port)), timeout=min(rem, 1.0))
                close_fn = getattr(conn, "close", None)
                if callable(close_fn):
                    close_fn()
                break
            except OSError as exc:
                last_err = exc
                if socket_connector is not socket.create_connection:
                    return False, f"readiness port {probe_host}:{port} unreachable: {exc}"
                rem_after = deadline - time.monotonic()
                if rem_after <= 0.0:
                    return False, f"readiness port {probe_host}:{port} unreachable: {exc}"
                time.sleep(min(poll_interval_seconds, rem_after))

    return True, "ok"


_PEM_CERT_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n]+?)\s*-----END CERTIFICATE-----"
)


def _read_asn1_der_tlv(buf: bytes, offset: int = 0) -> tuple[int, bytes, bytes, int]:
    if offset >= len(buf):
        raise ValueError("Truncated ASN.1 DER buffer while reading tag.")
    tag = buf[offset]
    pos = offset + 1
    if pos >= len(buf):
        raise ValueError("Truncated ASN.1 DER buffer while reading length.")
    first_len = buf[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or num_octets > 4 or pos + num_octets > len(buf):
            raise ValueError("Unsupported or truncated ASN.1 DER length encoding.")
        length = int.from_bytes(buf[pos : pos + num_octets], "big")
        pos += num_octets
    end = pos + length
    if end > len(buf):
        raise ValueError("Truncated ASN.1 DER value payload.")
    return tag, buf[offset:end], buf[pos:end], end


def _extract_x509_spki_der(cert_der: bytes) -> bytes:
    outer_tag, _, cert_body, outer_end = _read_asn1_der_tlv(cert_der, 0)
    if outer_tag != 0x30 or outer_end != len(cert_der):
        raise ValueError("Malformed X.509 certificate: outer element is not a single SEQUENCE.")
    tbs_tag, _, tbs_body, _ = _read_asn1_der_tlv(cert_body, 0)
    if tbs_tag != 0x30:
        raise ValueError("Malformed X.509 certificate: TBSCertificate is not a SEQUENCE.")
    cursor = 0
    fields: list[tuple[int, bytes]] = []
    while cursor < len(tbs_body):
        f_tag, f_raw, _, cursor = _read_asn1_der_tlv(tbs_body, cursor)
        fields.append((f_tag, f_raw))
    if not fields:
        raise ValueError("Empty X.509 TBSCertificate.")
    spki_index = 6 if fields[0][0] == 0xA0 else 5
    if len(fields) <= spki_index:
        raise ValueError(f"Malformed X.509 TBSCertificate: expected SPKI at index {spki_index}.")
    spki_tag, spki_raw = fields[spki_index]
    if spki_tag != 0x30:
        raise ValueError(f"Expected SubjectPublicKeyInfo SEQUENCE (0x30), got 0x{spki_tag:02x}.")
    return spki_raw


def _parse_java_properties_file(props_path: Path) -> dict[str, str]:
    if props_path.is_symlink() or not props_path.is_file():
        raise RuntimeError(f"Properties file must be a regular non-symlinked file: {props_path}")
    parsed: dict[str, str] = {}
    escape_map = {"\\": "\\", ":": ":", "=": "=", "t": "\t", "n": "\n", "r": "\r", "f": "\f"}
    for raw_line in props_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        sep_idx = -1
        for idx, ch in enumerate(line):
            if ch in ("=", ":"):
                bs_count = 0
                j = idx - 1
                while j >= 0 and line[j] == "\\":
                    bs_count += 1
                    j -= 1
                if bs_count % 2 == 0:
                    sep_idx = idx
                    break
        if sep_idx <= 0:
            continue
        key = line[:sep_idx].strip()
        val_raw = line[sep_idx + 1 :].strip()
        out_chars: list[str] = []
        i = 0
        while i < len(val_raw):
            if val_raw[i] == "\\" and i + 1 < len(val_raw) and val_raw[i + 1] in escape_map:
                out_chars.append(escape_map[val_raw[i + 1]])
                i += 2
                continue
            out_chars.append(val_raw[i])
            i += 1
        parsed[key] = "".join(out_chars)
    return parsed


def _extract_pkcs12_leaf_spki_sha256(
    keystore_path: Path,
    password: str,
    *,
    alias: str | None = None,
    timeout_seconds: float = 15.0,
) -> str:
    if keystore_path.is_symlink() or not keystore_path.is_file():
        raise RuntimeError(f"PKCS12 keystore must be a regular non-symlinked file: {keystore_path}")
    kt = shutil.which("keytool")
    ossl = shutil.which("openssl")
    cert_der: bytes | None = None
    env = {**os.environ, "CHAOSTERM_KS_PASS": password}
    if kt:
        kt_cmd = [
            kt,
            "-list",
            "-rfc",
            "-keystore",
            str(keystore_path),
            "-storetype",
            "PKCS12",
            "-storepass:env",
            "CHAOSTERM_KS_PASS",
        ]
        if alias and alias.strip():
            kt_cmd.extend(["-alias", alias.strip()])
        proc = subprocess.run(
            kt_cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode == 0:
            m = _PEM_CERT_BLOCK_RE.search(proc.stdout or "")
            if m is not None:
                cert_der = base64.b64decode("".join(m.group(1).split()))
        elif alias and alias.strip():
            raise RuntimeError(
                f"Failed to locate alias {alias.strip()!r} in PKCS12 keystore via keytool (exit {proc.returncode})."
            )
        elif not ossl:
            raise RuntimeError(f"Failed to read PKCS12 keystore via keytool (exit {proc.returncode}).")

    if cert_der is None:
        if alias and alias.strip():
            raise RuntimeError(
                f"Explicit keystore alias {alias.strip()!r} requires keytool certificate lookup."
            )
        if not ossl:
            raise RuntimeError("Neither keytool nor openssl is available to extract PKCS12 SPKI pin.")
        pem_proc = subprocess.run(
            [
                ossl,
                "pkcs12",
                "-in",
                str(keystore_path),
                "-passin",
                "env:CHAOSTERM_KS_PASS",
                "-nokeys",
                "-clcerts",
            ],
            env=env,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
        if pem_proc.returncode != 0:
            raise RuntimeError(f"Failed to read PKCS12 keystore via openssl (exit {pem_proc.returncode}).")
        der_proc = subprocess.run(
            [ossl, "x509", "-outform", "DER"],
            input=pem_proc.stdout,
            capture_output=True,
            timeout=timeout_seconds,
            check=True,
        )
        cert_der = der_proc.stdout

    return hashlib.sha256(_extract_x509_spki_der(cert_der)).hexdigest()


def snapshot_daemon_spki_identity(
    *,
    config_file: Path | None = None,
    keystore_path: Path | None = None,
    keystore_password: str | None = None,
) -> dict[str, object]:
    """Standalone SPKI pin & keystore/config SHA-256 snapshot (zero sibling imports, zero secrets)."""
    config_sha256: str | None = None
    client_spki_sha256: str | None = None
    resolved_ks: Path | None = keystore_path
    resolved_pw: str | None = keystore_password
    resolved_alias: str | None = None
    resolved_signing_ks: Path | None = None

    if config_file is not None:
        if config_file.is_symlink() or not config_file.is_file():
            raise RuntimeError(f"Config file must be a regular non-symlinked file: {config_file}")
        config_sha256 = compute_file_sha256(config_file)
        props = _parse_java_properties_file(config_file)
        raw_alias = (props.get("SERVER_KEY_ALIAS") or props.get("serverKeyAlias") or "").strip()
        if raw_alias:
            resolved_alias = raw_alias
        raw_client_spki = (
            props.get("CLIENT_SPKI_SHA256_HEX") or props.get("pinnedClientSpkiSha256Hex") or ""
        ).strip().lower()
        if _SHA256_HEX_RE.fullmatch(raw_client_spki):
            client_spki_sha256 = raw_client_spki
        if resolved_ks is None:
            raw_ks = (props.get("SERVER_KEYSTORE_PATH") or props.get("serverKeystorePath") or "").strip()
            if raw_ks:
                cand = Path(raw_ks).expanduser()
                if not cand.is_absolute():
                    cand = config_file.parent / cand
                if cand.is_symlink() or cand.parent.is_symlink():
                    raise RuntimeError(f"Refusing symlinked server keystore path: {cand}")
                resolved_ks = cand.resolve()
        if resolved_pw is None:
            pw_val = props.get("SERVER_KEYSTORE_PASSWORD") or props.get("serverKeystorePassword")
            if pw_val is not None:
                resolved_pw = pw_val
        for cand_signing in (
            config_file.parent / ".chaosterm-secrets" / "android-release-signing.p12",
            config_file.parent / "android-release-signing.p12",
        ):
            if cand_signing.is_symlink() or cand_signing.parent.is_symlink():
                raise RuntimeError(f"Refusing symlinked signing keystore path: {cand_signing}")
            if cand_signing.is_file():
                resolved_signing_ks = cand_signing
                break

    server_spki_sha256: str | None = None
    keystore_sha256: str | None = None
    if resolved_ks is not None:
        if resolved_pw is None:
            raise RuntimeError(
                "Unable to snapshot server SPKI pin: server keystore password is required when keystore path is set."
            )
        if resolved_ks.is_symlink() or not resolved_ks.is_file():
            raise RuntimeError(f"Server keystore must be a regular non-symlinked file: {resolved_ks}")
        server_spki_sha256 = _extract_pkcs12_leaf_spki_sha256(
            resolved_ks,
            resolved_pw,
            alias=resolved_alias,
        )
        keystore_sha256 = compute_file_sha256(resolved_ks)
    elif config_file is None:
        raise RuntimeError(
            "Unable to snapshot server SPKI pin: either config_file or keystore_path+keystore_password is required."
        )

    signing_sha256: str | None = None
    if resolved_signing_ks is not None and resolved_signing_ks.is_file() and not resolved_signing_ks.is_symlink():
        signing_sha256 = compute_file_sha256(resolved_signing_ks)

    return {
        "server_spki_sha256": server_spki_sha256,
        "client_spki_sha256": client_spki_sha256,
        "keystore_path": str(resolved_ks) if resolved_ks is not None else None,
        "keystore_sha256": keystore_sha256,
        "config_path": str(config_file) if config_file is not None else None,
        "config_sha256": config_sha256,
        "signing_keystore_sha256": signing_sha256,
    }


def verify_spki_pin_preserved(
    before_snapshot: dict[str, object],
    after_snapshot: dict[str, object],
    *,
    live_spki_sha256: str | None = None,
) -> tuple[bool, str]:
    """Assert frozen SPKI pins and identity keystores survived upgrade unchanged (constant-time)."""
    before_srv_raw = before_snapshot.get("server_spki_sha256")
    after_srv_raw = after_snapshot.get("server_spki_sha256")
    if before_srv_raw is not None:
        before_srv = str(before_srv_raw).strip().lower()
        after_srv = str(after_srv_raw or "").strip().lower()
        if not _SHA256_HEX_RE.fullmatch(before_srv) or not _SHA256_HEX_RE.fullmatch(after_srv):
            return False, "invalid SPKI SHA-256 snapshot format"
        if not hmac.compare_digest(before_srv, after_srv):
            return False, f"server SPKI pin drifted: before={before_srv[:16]}... after={after_srv[:16]}..."
        if live_spki_sha256 is not None:
            norm_live = live_spki_sha256.strip().lower()
            if not _SHA256_HEX_RE.fullmatch(norm_live) or not hmac.compare_digest(before_srv, norm_live):
                return False, "live mTLS/health server SPKI pin mismatch against pre-upgrade snapshot"
    elif live_spki_sha256 is not None:
        return False, "live SPKI verification requested but pre-upgrade snapshot had no server SPKI pin"

    for field, label in (
        ("client_spki_sha256", "pinned client SPKI"),
        ("keystore_sha256", "server PKCS12 keystore"),
        ("config_sha256", "chaosterm-lock.properties"),
        ("signing_keystore_sha256", "RSA-4096 signing keystore"),
    ):
        b_val = before_snapshot.get(field)
        a_val = after_snapshot.get(field)
        if b_val is not None:
            if not isinstance(a_val, str) or not hmac.compare_digest(str(b_val), a_val):
                return False, f"{label} digest changed during daemon upgrade"

    return True, "ok"


def probe_live_tls_server_spki_sha256(
    host: str,
    port: int,
    *,
    client_cert_pem: Path | None = None,
    client_key_pem: Path | None = None,
    timeout_seconds: float = 5.0,
    poll_interval_seconds: float = 0.15,
) -> str | None:
    """Connect over TLS 1.3 mTLS to the daemon listener (bounded retry) and verify live peer SPKI + GET /health."""
    if client_cert_pem is None or client_key_pem is None:
        raise RuntimeError(
            "Live mTLS SPKI probe requires paired --client-cert-pem and --client-key-pem "
            "(daemon enforces setNeedClientAuth(true))."
        )
    if client_cert_pem.is_symlink() or not client_cert_pem.is_file():
        raise RuntimeError(f"Client cert PEM must be a regular non-symlinked file: {client_cert_pem}")
    if client_key_pem.is_symlink() or not client_key_pem.is_file():
        raise RuntimeError(f"Client key PEM must be a regular non-symlinked file: {client_key_pem}")

    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(client_cert_pem), keyfile=str(client_key_pem))
    bounded = max(0.5, float(timeout_seconds))
    deadline = time.monotonic() + bounded
    last_exc: Exception | None = None
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise RuntimeError(f"Live mTLS /health probe timed out after {bounded:.2f}s: {last_exc}")
        try:
            with socket.create_connection((host, int(port)), timeout=min(rem, 2.0)) as raw_sock:
                raw_sock.settimeout(min(rem, 2.0))
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    cert_der = tls_sock.getpeercert(binary_form=True)
                    if not cert_der:
                        return None
                    spki_der = _extract_x509_spki_der(cert_der)
                    peer_spki = hashlib.sha256(spki_der).hexdigest()
                    req = f"GET /health HTTP/1.1\r\nHost: {host}:{int(port)}\r\nConnection: close\r\n\r\n"
                    tls_sock.sendall(req.encode("ascii"))
                    chunks: list[bytes] = []
                    while True:
                        data = tls_sock.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                    resp = b"".join(chunks).decode("utf-8", errors="replace")
                    if not resp.startswith("HTTP/1.1 200 OK") or "\r\n\r\n" not in resp:
                        raise RuntimeError(f"Unexpected /health response: {resp[:120]!r}")
                    body = json.loads(resp.split("\r\n\r\n", 1)[1])
                    health_spki = str(body.get("spkiSha256Hex", "")).strip().lower()
                    if not health_spki or not hmac.compare_digest(health_spki, peer_spki):
                        raise RuntimeError("Live /health spkiSha256Hex mismatch against TLS 1.3 peer cert")
                    return peer_spki
        except OSError as exc:
            last_exc = exc
            rem_after = deadline - time.monotonic()
            if rem_after <= 0.0:
                raise RuntimeError(f"Live mTLS /health probe failed: {exc}") from exc
            time.sleep(min(poll_interval_seconds, rem_after))


def _load_spki_guard_helpers() -> tuple[
    Callable[..., dict[str, object]],
    Callable[..., tuple[bool, str]],
]:
    return snapshot_daemon_spki_identity, verify_spki_pin_preserved


def supervised_upgrade_daemon_jar(
    *,
    source_jar: Path,
    target_os: str,
    java_bin: Path,
    home_dir: Path | None = None,
    config_file: Path | None = None,
    daemon_props: Path | None = None,
    expected_sha256: str | None = None,
    signature_path: Path | None = None,
    public_key_path: Path | None = None,
    port: int | None = 9443,
    probe_port: bool = False,
    probe_timeout_seconds: float = 5.0,
    pre_swap_callback: Callable[[Path], None] | None = None,
    restart_callback: Callable[[Path], None] | None = None,
    health_probe: Callable[[Path], tuple[bool, str]] | None = None,
    verify_spki_pin: bool = True,
    spki_snapshot_fn: Callable[[], dict[str, object]] | None = None,
    live_spki_probe_fn: Callable[[Path], str | None] | None = None,
    expected_version: str | None = None,
) -> dict[str, object]:
    """Verify SHA-256/signature on a staged copy (TOCTOU-free), snapshot SPKI pin pre-flight,
    swap shaded JAR with backup, probe health + SPKI pin preservation within bounded timeout
    (CE-CMD-BOUND-001), and auto-rollback on failure.

    Never modifies `chaosterm-lock.properties` (0600) or `.chaosterm-secrets/`.
    """
    if source_jar.is_symlink() or not source_jar.is_file():
        raise RuntimeError(f"Candidate daemon JAR must be a regular non-symlinked file: {source_jar}")
    dest_jar = resolve_persistent_jar_path(target_os, home_dir=home_dir)
    ensure_private_dir(dest_jar.parent)

    snapshot_fn = spki_snapshot_fn
    verify_spki_fn: Callable[..., tuple[bool, str]] | None = None
    if verify_spki_pin and config_file is not None and (config_file.is_symlink() or not config_file.is_file()):
        raise RuntimeError(f"Configured lock file for SPKI pin guard does not exist or is symlinked: {config_file}")
    if verify_spki_pin and (snapshot_fn is not None or config_file is not None):
        default_snapshot_fn, verify_spki_fn = _load_spki_guard_helpers()
        if snapshot_fn is None:
            snapshot_fn = lambda: default_snapshot_fn(config_file=config_file)

    before_spki_snapshot: dict[str, object] | None = None
    spki_before: str | None = None
    if snapshot_fn is not None:
        before_spki_snapshot = snapshot_fn()
        spki_before = str(before_spki_snapshot.get("server_spki_sha256") or "") or None

    staged_candidate = dest_jar.with_name(f".{dest_jar.name}.candidate.{secrets.token_hex(6)}")
    idempotent_noop = False
    try:
        atomic_copy_file(source_jar, staged_candidate, mode=0o600)
        verified_sha256 = verify_daemon_jar_integrity(
            staged_candidate,
            expected_sha256=expected_sha256,
            signature_path=signature_path,
            public_key_path=public_key_path,
        )
        backup_jar = dest_jar.with_name(dest_jar.name + ".prev")
        if backup_jar.is_symlink():
            raise RuntimeError(f"Refusing symlinked backup JAR: {backup_jar}")
        had_previous = dest_jar.is_file() and not dest_jar.is_symlink()
        previous_sha256: str | None = None
        if had_previous:
            previous_sha256 = compute_file_sha256(dest_jar)
            idempotent_noop = hmac.compare_digest(previous_sha256, verified_sha256)
            if not idempotent_noop or not backup_jar.is_file():
                atomic_copy_file(dest_jar, backup_jar, mode=0o600)

        def _run_probe(jar_target: Path, *, check_expected_version: bool) -> tuple[bool, str]:
            if health_probe is not None:
                return health_probe(jar_target)
            return probe_daemon_readiness(
                java_bin=java_bin,
                daemon_jar=jar_target,
                config_file=config_file,
                daemon_props=daemon_props,
                port=port,
                probe_port=probe_port,
                timeout_seconds=probe_timeout_seconds,
                expected_version=expected_version if check_expected_version else None,
                expected_server_spki_sha256=spki_before,
            )

        if idempotent_noop:
            # Avoid unnecessary daemon stop/restart when the identical JAR is already active and healthy.
            idem_ok, _ = _run_probe(dest_jar, check_expected_version=True)
            if idem_ok:
                spki_ok_idem = None if before_spki_snapshot is None else False
                spki_after_idem = spki_before
                if before_spki_snapshot is not None and snapshot_fn is not None and verify_spki_fn is not None:
                    after_idem = snapshot_fn()
                    spki_after_idem = str(after_idem.get("server_spki_sha256") or "") or None
                    live_idem = live_spki_probe_fn(dest_jar) if live_spki_probe_fn is not None else None
                    spki_ok_idem, _ = verify_spki_fn(
                        before_spki_snapshot, after_idem, live_spki_sha256=live_idem
                    )
                if spki_ok_idem is not False:
                    staged_candidate.unlink(missing_ok=True)
                    return {
                        "upgraded": True,
                        "rolled_back": False,
                        "restored_healthy": True,
                        "idempotent_noop": True,
                        "spki_pin_preserved": spki_ok_idem,
                        "spki_sha256_before": spki_before,
                        "spki_sha256_after": spki_after_idem,
                        "active_jar": str(dest_jar),
                        "active_sha256": verified_sha256,
                        "backup_jar": str(backup_jar) if backup_jar.is_file() else None,
                        "reason": "ok",
                    }

        if pre_swap_callback is not None:
            pre_swap_callback(dest_jar)
        os.replace(staged_candidate, dest_jar)
        _fsync_parent_dir(dest_jar.parent)
    except Exception:
        staged_candidate.unlink(missing_ok=True)
        raise

    failure_reason: str | None = None
    spki_preserved: bool | None = None if before_spki_snapshot is None else False
    spki_after: str | None = None
    try:
        if restart_callback is not None:
            restart_callback(dest_jar)
        ok, detail = _run_probe(dest_jar, check_expected_version=True)
        if not ok:
            failure_reason = detail
        elif before_spki_snapshot is not None and snapshot_fn is not None and verify_spki_fn is not None:
            after_spki_snapshot = snapshot_fn()
            spki_after = str(after_spki_snapshot.get("server_spki_sha256") or "") or None
            live_spki = live_spki_probe_fn(dest_jar) if live_spki_probe_fn is not None else None
            pin_ok, pin_detail = verify_spki_fn(
                before_spki_snapshot,
                after_spki_snapshot,
                live_spki_sha256=live_spki,
            )
            spki_preserved = pin_ok
            if not pin_ok:
                failure_reason = f"SPKI pin preservation check failed: {pin_detail}"
    except Exception as exc:
        failure_reason = str(exc)

    if failure_reason is None:
        return {
            "upgraded": True,
            "rolled_back": False,
            "restored_healthy": True,
            "idempotent_noop": idempotent_noop,
            "spki_pin_preserved": spki_preserved,
            "spki_sha256_before": spki_before,
            "spki_sha256_after": spki_after or spki_before,
            "active_jar": str(dest_jar),
            "active_sha256": verified_sha256,
            "backup_jar": str(backup_jar) if had_previous else None,
            "reason": "ok",
        }

    # Automatic rollback to previous known-good JAR without touching 0600 lock/secret files.
    backup_digest_matches = (
        had_previous
        and previous_sha256 is not None
        and backup_jar.is_file()
        and not backup_jar.is_symlink()
        and hmac.compare_digest(compute_file_sha256(backup_jar), previous_sha256)
    )
    if backup_digest_matches:
        if pre_swap_callback is not None:
            pre_swap_callback(dest_jar)
        atomic_copy_file(backup_jar, dest_jar, mode=0o600)
        restored_ok = False
        try:
            if restart_callback is not None:
                restart_callback(dest_jar)
            restored_ok, _ = _run_probe(dest_jar, check_expected_version=False)
            if restored_ok and before_spki_snapshot is not None and snapshot_fn is not None and verify_spki_fn is not None:
                after_rb_snapshot = snapshot_fn()
                spki_after = str(after_rb_snapshot.get("server_spki_sha256") or "") or None
                live_rb_spki = live_spki_probe_fn(dest_jar) if live_spki_probe_fn is not None else None
                rb_pin_ok, _ = verify_spki_fn(
                    before_spki_snapshot,
                    after_rb_snapshot,
                    live_spki_sha256=live_rb_spki,
                )
                spki_preserved = rb_pin_ok
                restored_ok = restored_ok and rb_pin_ok
        except Exception:
            restored_ok = False
        return {
            "upgraded": False,
            "rolled_back": True,
            "restored_healthy": restored_ok,
            "idempotent_noop": False,
            "spki_pin_preserved": spki_preserved,
            "spki_sha256_before": spki_before,
            "spki_sha256_after": spki_after,
            "active_jar": str(dest_jar),
            "active_sha256": previous_sha256,
            "backup_jar": str(backup_jar),
            "reason": failure_reason,
        }

    if not had_previous:
        if pre_swap_callback is not None:
            pre_swap_callback(dest_jar)
        dest_jar.unlink(missing_ok=True)
    return {
        "upgraded": False,
        "rolled_back": False,
        "restored_healthy": False,
        "idempotent_noop": False,
        "spki_pin_preserved": spki_preserved,
        "spki_sha256_before": spki_before,
        "spki_sha256_after": spki_after,
        "active_jar": str(dest_jar),
        "active_sha256": None if not had_previous else compute_file_sha256(dest_jar) if dest_jar.is_file() else None,
        "backup_jar": str(backup_jar) if backup_jar.is_file() and not backup_jar.is_symlink() else None,
        "reason": failure_reason,
    }


def is_legacy_systemd_unit_name(unit_name: str) -> bool:
    if unit_name == SYSTEMD_SERVICE_NAME:
        return False
    if unit_name in LEGACY_SYSTEMD_SERVICE_NAMES:
        return True
    return any(fnmatch.fnmatchcase(unit_name, pat) for pat in LEGACY_SYSTEMD_SERVICE_GLOBS)


def list_legacy_systemd_unit_names(systemd_user_dir: Path) -> list[str]:
    if not systemd_user_dir.is_dir():
        return []
    return sorted(
        entry.name
        for entry in systemd_user_dir.iterdir()
        if (entry.is_file() or entry.is_symlink()) and is_legacy_systemd_unit_name(entry.name)
    )


def is_systemd_unit_active(systemctl_bin: str, unit_name: str) -> bool:
    proc = subprocess.run(
        [systemctl_bin, "--user", "is-active", unit_name],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0 and proc.stdout.strip() == "active"


def stage_and_verify_runtime_killmode_dropins(
    systemd_user_dir: Path,
    systemctl_bin: str,
    active_units: list[str],
) -> list[Path]:
    staged_files: list[Path] = []
    try:
        for unit_name in active_units:
            dropin_dir = ensure_private_dir(systemd_user_dir / f"{unit_name}.d")
            dropin_file = dropin_dir / KILLMODE_DROPIN_FILENAME
            atomic_write_private_bytes(dropin_file, KILLMODE_DROPIN_CONTENT)
            staged_files.append(dropin_file)
        if not staged_files:
            return []
        subprocess.run([systemctl_bin, "--user", "daemon-reload"], check=True)
        for unit_name in active_units:
            show_proc = subprocess.run(
                [systemctl_bin, "--user", "show", unit_name, "-p", "KillMode", "--value"],
                capture_output=True,
                text=True,
                check=True,
            )
            raw_val = show_proc.stdout.strip()
            if raw_val.startswith("KillMode="):
                raw_val = raw_val.split("=", 1)[1].strip()
            if raw_val != "process":
                raise RuntimeError(
                    f"Refusing to stop or restart {unit_name}: live systemd KillMode={raw_val!r} (expected 'process')."
                )
        return staged_files
    except BaseException:
        cleanup_runtime_killmode_dropins(staged_files, systemctl_bin)
        raise


def cleanup_runtime_killmode_dropins(
    staged_dropins: list[Path],
    systemctl_bin: str | None,
) -> None:
    if not staged_dropins:
        return
    for dropin_file in staged_dropins:
        dropin_file.unlink(missing_ok=True)
        parent = dropin_file.parent
        if parent.is_dir():
            try:
                if not any(parent.iterdir()):
                    parent.rmdir()
            except OSError:
                pass
    if systemctl_bin:
        subprocess.run([systemctl_bin, "--user", "daemon-reload"], check=True)


def retire_legacy_systemd_units(
    systemd_user_dir: Path,
    *,
    activate: bool = True,
) -> list[str]:
    """
    Disable, stop, and remove legacy `chaos-pocket-terminal.service` or `*-pocket-term*.service`
    user units prior to `daemon-reload` and `enable --now chaos-terminal.service`.
    """
    if not systemd_user_dir.is_dir():
        return []

    retired: list[str] = []
    systemctl_bin = shutil.which("systemctl") if activate else None
    candidates = sorted(
        (
            entry
            for entry in systemd_user_dir.iterdir()
            if (entry.is_file() or entry.is_symlink()) and is_legacy_systemd_unit_name(entry.name)
        ),
        key=lambda p: p.name,
    )
    for unit_file in candidates:
        unit_name = unit_file.name
        if systemctl_bin:
            subprocess.run(
                [systemctl_bin, "--user", "disable", "--now", unit_name],
                capture_output=True,
                check=False,
            )
        unit_file.unlink(missing_ok=True)
        for wants_dir in systemd_user_dir.glob("*.wants"):
            if wants_dir.is_dir():
                want_entry = wants_dir / unit_name
                if want_entry.is_symlink() or want_entry.is_file():
                    want_entry.unlink(missing_ok=True)
        retired.append(unit_name)
    return retired


def is_legacy_launchd_plist_name(plist_name: str) -> bool:
    if plist_name == f"{LAUNCHD_LABEL}.plist":
        return False
    if any(plist_name == f"{lbl}.plist" for lbl in LEGACY_LAUNCHD_LABELS):
        return True
    return fnmatch.fnmatchcase(plist_name, "*pocket-term*.plist") or fnmatch.fnmatchcase(
        plist_name, "*chaosterm*.plist"
    )


def retire_legacy_launchd_plists(
    launch_agents_dir: Path,
    *,
    activate: bool = True,
) -> list[str]:
    """
    Boot out and remove legacy macOS LaunchAgent plists (such as `io.shafthq.chaosterm.daemon.plist`)
    when migrating to `org.automatest.chaos-terminal.plist`.
    """
    if not launch_agents_dir.is_dir():
        return []
    retired: list[str] = []
    launchctl_bin = shutil.which("launchctl") if (activate and hasattr(os, "getuid")) else None
    uid = os.getuid() if hasattr(os, "getuid") else 0
    candidates = sorted(
        (
            entry
            for entry in launch_agents_dir.iterdir()
            if (entry.is_file() or entry.is_symlink()) and is_legacy_launchd_plist_name(entry.name)
        ),
        key=lambda p: p.name,
    )
    for plist_file in candidates:
        if launchctl_bin:
            subprocess.run(
                [launchctl_bin, "bootout", f"gui/{uid}", str(plist_file)],
                capture_output=True,
                check=False,
            )
        plist_file.unlink(missing_ok=True)
        retired.append(plist_file.name)
    return retired


def retire_legacy_windows_autostart(
    service_dir: Path,
    *,
    activate: bool = True,
) -> list[str]:
    """
    Delete legacy Windows Scheduled Tasks (`ChaosPocketTerminalDaemon`) and legacy `.cmd` launchers.
    """
    retired: list[str] = []
    schtasks_bin = shutil.which("schtasks") if activate else None
    for legacy_task in LEGACY_WINDOWS_TASK_NAMES:
        if schtasks_bin:
            subprocess.run(
                [schtasks_bin, "/Delete", "/F", "/TN", legacy_task],
                capture_output=True,
                check=False,
            )
        legacy_cmd = service_dir / f"{legacy_task}.cmd"
        if legacy_cmd.is_file() or legacy_cmd.is_symlink():
            legacy_cmd.unlink(missing_ok=True)
            retired.append(legacy_cmd.name)
    return retired


def resolve_bundled_desktop_hook(script_dir: Path | None = None) -> Path | None:
    base = (script_dir or Path(__file__).resolve().parent).resolve()
    for candidate in (base / DESKTOP_HOOK_FILENAME, base / "scripts" / DESKTOP_HOOK_FILENAME):
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    return None


_LEGACY_HOOK_HEADER_COMMENT_RE = re.compile(
    r"^\s*#.*(?:"
    r"chaos[\s_-]*terminal"
    r"|pocket[\s_-]*term"
    r"|auto-mirror\s+interactive\s+desktop\s+terminal"
    r"|desktop[\s_-]*terminal[\s_-]*hook"
    r")",
    re.IGNORECASE,
)
_LEGACY_HOOK_FENCE_START_RE = re.compile(
    r"^\s*#\s*(?:>>>+|BEGIN\b).*(?:chaos[\s_-]*terminal|pocket[\s_-]*term)",
    re.IGNORECASE,
)
_LEGACY_HOOK_FENCE_END_RE = re.compile(
    r"^\s*#\s*(?:<<<+|END\b).*(?:chaos[\s_-]*terminal|pocket[\s_-]*term)",
    re.IGNORECASE,
)
_SHELL_IF_OPEN_RE = re.compile(r"(?:^|[;&|()\s])if(?:\s|$)")
_SHELL_FI_CLOSE_RE = re.compile(r"(?:^|[;&|()\s])fi(?:\s|[;&|)]|$)")


def _sync_single_hook_target(src: Path, target_hook: Path, src_bytes: bytes) -> Path:
    if target_hook.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlinked destination file: {target_hook}")
    if target_hook.is_file():
        try:
            if target_hook.read_bytes() == src_bytes:
                if os.name != "nt" and platform.system().lower() != "windows":
                    cur_mode = stat.S_IMODE(target_hook.stat().st_mode)
                    if cur_mode != 0o700:
                        _apply_owner_only_chmod(target_hook, 0o700)
                return target_hook.resolve()
        except OSError:
            pass
    return atomic_copy_file(src, target_hook, mode=0o700)


def _discover_existing_legacy_hook_files(home: Path, cfg_base: Path, canonical_hook: Path) -> list[Path]:
    candidates: list[Path] = []
    direct_dot = home / ".chaos-terminal" / DESKTOP_HOOK_FILENAME
    if direct_dot.is_file() and not direct_dot.is_symlink():
        candidates.append(direct_dot)

    if home.is_dir():
        for entry in sorted(home.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or not entry.is_dir():
                continue
            if fnmatch.fnmatchcase(entry.name, ".*pocket-term*"):
                hook_cand = entry / DESKTOP_HOOK_FILENAME
                if hook_cand.is_file() and not hook_cand.is_symlink():
                    candidates.append(hook_cand)

    if cfg_base.is_dir():
        for entry in sorted(cfg_base.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or not entry.is_dir():
                continue
            if entry.name == "chaos-pocket-terminal" or fnmatch.fnmatchcase(entry.name, "*pocket-term*"):
                hook_cand = entry / DESKTOP_HOOK_FILENAME
                if hook_cand.is_file() and not hook_cand.is_symlink():
                    candidates.append(hook_cand)

    canonical_resolved = canonical_hook.resolve()
    seen: set[Path] = {canonical_resolved}
    unique_targets: list[Path] = []
    for cand in candidates:
        resolved = cand.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique_targets.append(cand)
    return unique_targets


def deploy_desktop_terminal_hook(
    home_dir: Path | None = None,
    source_hook: Path | None = None,
) -> Path | None:
    src = source_hook if source_hook is not None else resolve_bundled_desktop_hook()
    if src is None or not src.is_file():
        return None
    src_bytes = src.read_bytes()
    home = (home_dir or Path.home()).expanduser().resolve()
    cfg_base = resolve_config_base_dir(home_dir=home_dir)
    target_dir = ensure_private_dir(cfg_base / "chaos-terminal")
    target_hook = target_dir / DESKTOP_HOOK_FILENAME
    deployed = _sync_single_hook_target(src, target_hook, src_bytes)

    # P0-UPG-01: Overwrite any pre-existing legacy hook files in-place with 0o700 guarded hook content
    for legacy_hook in _discover_existing_legacy_hook_files(home, cfg_base, deployed):
        _sync_single_hook_target(src, legacy_hook, src_bytes)

    return deployed


def _is_legacy_inline_desk_tmux_code(code_text: str) -> bool:
    return (
        "tmux" in code_text
        and "new-session" in code_text
        and (
            "-desk-" in code_text
            or "CHAOSTERM_HOOK_ACTIVE" in code_text
            or "CHAOS_TERM_SESSION_ID" in code_text
        )
    )


def _pop_trailing_legacy_hook_headers(out_lines: list[str]) -> None:
    while out_lines:
        tail = out_lines[-1]
        if _LEGACY_HOOK_HEADER_COMMENT_RE.match(tail):
            out_lines.pop()
            continue
        break


def _strip_legacy_inline_tmux_hook_blocks(raw_lines: list[str]) -> tuple[list[str], bool]:
    stripped_any = False
    out: list[str] = []
    n = len(raw_lines)
    idx = 0

    while idx < n:
        line = raw_lines[idx]
        lstripped = line.lstrip()

        if _LEGACY_HOOK_FENCE_START_RE.match(line):
            end_idx = idx + 1
            while end_idx < n and not _LEGACY_HOOK_FENCE_END_RE.match(raw_lines[end_idx]):
                end_idx += 1
            if end_idx < n:
                _pop_trailing_legacy_hook_headers(out)
                stripped_any = True
                idx = end_idx + 1
                continue

        if not lstripped.startswith("#"):
            code_part = lstripped.split("#", 1)[0]
            if lstripped.startswith("if ") or lstripped.startswith("if\t") or lstripped == "if":
                depth = 0
                scan = idx
                block_code_lines: list[str] = []
                closed_at = -1
                in_continuation = False
                while scan < n:
                    cur = raw_lines[scan]
                    cur_strip = cur.lstrip()
                    if not cur_strip.startswith("#"):
                        cur_code = cur_strip.split("#", 1)[0].rstrip()
                        block_code_lines.append(cur_code)
                        if not in_continuation:
                            opens = len(_SHELL_IF_OPEN_RE.findall(cur_code))
                            closes = len(_SHELL_FI_CLOSE_RE.findall(cur_code))
                            depth += opens - closes
                        else:
                            closes = len(_SHELL_FI_CLOSE_RE.findall(cur_code))
                            depth -= closes
                        in_continuation = cur_code.endswith("\\")
                        if depth <= 0 and not in_continuation:
                            closed_at = scan
                            break
                    else:
                        in_continuation = False
                    scan += 1

                if closed_at >= idx:
                    joined_code = "\n".join(block_code_lines)
                    is_inline_tmux = _is_legacy_inline_desk_tmux_code(joined_code)
                    is_pre_guard = (
                        "_managed_pty=" in joined_code
                        and "_MANAGED_PTY" in joined_code
                        and (closed_at + 1) < n
                    )
                    if is_pre_guard and not is_inline_tmux:
                        la = closed_at + 1
                        while la < n and not raw_lines[la].strip():
                            la += 1
                        lookahead_slice = "\n".join(
                            ln for ln in raw_lines[la : min(n, la + 45)] if not ln.lstrip().startswith("#")
                        )
                        if _is_legacy_inline_desk_tmux_code(lookahead_slice):
                            while out and re.match(r"^\s*_[A-Za-z0-9_]*managed_pty=0\s*$", out[-1]):
                                out.pop()
                            _pop_trailing_legacy_hook_headers(out)
                            stripped_any = True
                            idx = closed_at + 1
                            continue
                    if is_inline_tmux:
                        while out and re.match(r"^\s*_[A-Za-z0-9_]*managed_pty=0\s*$", out[-1]):
                            out.pop()
                        _pop_trailing_legacy_hook_headers(out)
                        stripped_any = True
                        idx = closed_at + 1
                        continue

            if "desktop-terminal-hook.sh" not in line and _is_legacy_inline_desk_tmux_code(code_part):
                _pop_trailing_legacy_hook_headers(out)
                stripped_any = True
                idx += 1
                continue

        out.append(line)
        idx += 1

    return out, stripped_any


def _migrate_bashrc_hook_text_internal(
    original_text: str,
    *,
    opt_in_install: bool = False,
) -> tuple[str, bool, bool]:
    had_trailing_newline = original_text.endswith("\n") or not original_text
    raw_lines = original_text.splitlines()
    cleaned_lines, stripped_inline_hook = _strip_legacy_inline_tmux_hook_blocks(raw_lines)

    found_active_external_hook = False
    seen_migrated_hook_lines: set[str] = set()
    out_lines: list[str] = []

    for line in cleaned_lines:
        lstripped = line.lstrip()
        if not lstripped.startswith("#") and "desktop-terminal-hook.sh" in line:
            migrated = _BASHRC_HOOK_TOKEN_RE.sub(CANONICAL_BASHRC_HOOK_PATH_EXPR, line)
            if CANONICAL_BASHRC_HOOK_PATH_EXPR in migrated or "desktop-terminal-hook.sh" in migrated:
                found_active_external_hook = True
                dedup_key = migrated.strip()
                if dedup_key in seen_migrated_hook_lines:
                    continue
                seen_migrated_hook_lines.add(dedup_key)
                out_lines.append(migrated)
                continue
        out_lines.append(line)

    if not found_active_external_hook and (opt_in_install or stripped_inline_hook):
        while out_lines and not out_lines[-1].strip():
            out_lines.pop()
        if out_lines:
            out_lines.append("")
        out_lines.append(CANONICAL_BASHRC_HOOK_LINE)
        had_trailing_newline = True

    updated_text = "\n".join(out_lines)
    if out_lines and had_trailing_newline:
        updated_text += "\n"

    return updated_text, (updated_text != original_text), stripped_inline_hook


def migrate_bashrc_hook_text(
    original_text: str,
    *,
    opt_in_install: bool = False,
) -> tuple[str, bool]:
    updated_text, changed, _ = _migrate_bashrc_hook_text_internal(
        original_text,
        opt_in_install=opt_in_install,
    )
    return updated_text, changed


def migrate_or_install_bashrc_hook(
    home_dir: Path | None = None,
    *,
    opt_in_install: bool = False,
) -> bool:
    home = (home_dir or Path.home()).expanduser().resolve()
    bashrc_path = home / ".bashrc"
    if bashrc_path.is_symlink():
        raise RuntimeError(f"Refusing to modify symlinked shell rc file: {bashrc_path}")

    if bashrc_path.is_file():
        orig_mode = _owner_only_file_mode(stat.S_IMODE(bashrc_path.stat().st_mode) or 0o600)
        original_text = bashrc_path.read_text(encoding="utf-8")
    else:
        if not opt_in_install:
            return False
        orig_mode = 0o600
        original_text = ""

    updated_text, changed, stripped_inline = _migrate_bashrc_hook_text_internal(
        original_text,
        opt_in_install=opt_in_install,
    )
    if changed:
        if stripped_inline and original_text:
            bak_path = home / ".bashrc.bak"
            if not bak_path.exists() and not bak_path.is_symlink():
                atomic_write_mode_bytes(bak_path, original_text.encode("utf-8"), mode=orig_mode)
        atomic_write_mode_bytes(bashrc_path, updated_text.encode("utf-8"), mode=orig_mode)
    return changed


def _validate_clean_path_str(value: str, label: str) -> str:
    if not value or _UNSAFE_CTRL_RE.search(value):
        raise ValueError(f"Invalid {label}: contains empty or control characters.")
    return value


def detect_existing_systemd_mode(service_path: Path) -> str | None:
    """Detect active daemon network mode from an existing Linux systemd unit's ExecStart."""
    if not service_path.is_file() or service_path.is_symlink():
        return None
    try:
        text = service_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("ExecStart="):
            if "--internet-tunnel" in line:
                return "internet-tunnel"
            if "--tunnel-only" in line:
                return "tunnel-only"
            if "--lan-only" in line:
                return "lan-only"
    return None


def migrate_embedded_lock_from_jar(jar_path: Path, config_dir: Path) -> dict[str, Any]:
    """Safely extract embedded mTLS keystore and chaosterm-lock.properties to 0600 files if absent."""
    if not jar_path.is_file() or jar_path.is_symlink():
        return {"migrated": False, "reason": "jar_missing_or_symlink"}
    p12_dst = config_dir / "chaos-server-mtls.p12"
    lock_dst = config_dir / "chaosterm-lock.properties"
    if p12_dst.is_symlink() or lock_dst.is_symlink():
        raise RuntimeError(f"Refusing symlinked lock/keystore target in {config_dir}")
    if lock_dst.is_file() and p12_dst.is_file():
        return {"migrated": False, "reason": "already_externalized", "lock_path": str(lock_dst)}
    with zipfile.ZipFile(jar_path, "r") as zf:
        names = set(zf.namelist())
        if "certs/chaos-server-mtls.p12" not in names or "chaosterm-lock.properties" not in names:
            return {"migrated": False, "reason": "not_embedded"}
        p12_bytes = zf.read("certs/chaos-server-mtls.p12")
        lock_text = zf.read("chaosterm-lock.properties").decode("utf-8")
    ensure_private_dir(config_dir)
    if not p12_dst.is_file():
        atomic_write_private_bytes(p12_dst, p12_bytes)
    has_ks_path = any(
        ln.strip().startswith(("SERVER_KEYSTORE_PATH=", "serverKeystorePath="))
        for ln in lock_text.splitlines()
    )
    if not has_ks_path:
        lock_text = lock_text.rstrip("\n") + f"\nSERVER_KEYSTORE_PATH={p12_dst}\n"
    if not lock_dst.is_file():
        atomic_write_private_bytes(lock_dst, lock_text.encode("utf-8"))
    return {"migrated": True, "lock_path": str(lock_dst), "keystore_path": str(p12_dst)}


def build_daemon_command_lists(
    *,
    java_bin: Path,
    daemon_jar: Path,
    config_file: Path | None = None,
    daemon_props: Path | None = None,
    cloudflared_token_file: Path | None = None,
    port: int | None = None,
    mode: str = "default",
    no_beacon: bool = False,
    error_file_path: Path | None = None,
) -> tuple[list[str], list[str]]:
    """
    Build fixed-argv `(doctor_preflight_argv, daemon_exec_argv)` lists with zero inline secrets.
    """
    java_str = _validate_clean_path_str(str(java_bin), "java binary path")
    jar_str = _validate_clean_path_str(str(daemon_jar), "daemon JAR path")

    shared_cfg_flags: list[str] = []
    if config_file is not None:
        shared_cfg_flags.extend(["--config", _validate_clean_path_str(str(config_file), "--config path")])
    if daemon_props is not None:
        shared_cfg_flags.extend(
            ["--daemon-props", _validate_clean_path_str(str(daemon_props), "--daemon-props path")]
        )

    doctor_argv = [java_str, "-jar", jar_str, *shared_cfg_flags, "--doctor", "--quiet", "--offline"]
    jvm_flags: list[str] = []
    if error_file_path is not None:
        jvm_flags.append(f"-XX:ErrorFile={_validate_clean_path_str(str(error_file_path), 'error file path')}")
    exec_argv = [java_str, *jvm_flags, "-jar", jar_str, *shared_cfg_flags]

    if port is not None:
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid --port {port}: expected 1..65535.")
        exec_argv.extend(["--port", str(port)])

    if mode == "lan-only":
        exec_argv.append("--lan-only")
    elif mode == "internet-tunnel":
        exec_argv.append("--internet-tunnel")
    elif mode == "tunnel-only":
        exec_argv.append("--tunnel-only")
    elif mode != "default":
        raise ValueError(f"Unsupported --mode {mode!r}.")

    if cloudflared_token_file is not None:
        exec_argv.extend(
            [
                "--cloudflared-token-file",
                _validate_clean_path_str(str(cloudflared_token_file), "--cloudflared-token-file path"),
            ]
        )
    if no_beacon:
        exec_argv.append("--no-beacon")

    return doctor_argv, exec_argv


def _systemd_escape_arg(arg: str) -> str:
    """Quote a single systemd ExecStart token safely without shell expansion."""
    _validate_clean_path_str(arg, "systemd argument")
    escaped = arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    if re.fullmatch(r"[A-Za-z0-9_./:@=-]+", arg) and "%" not in arg and "$" not in arg:
        return arg
    return f'"{escaped}"'


def render_systemd_user_unit(
    *,
    working_dir: Path,
    doctor_argv: list[str],
    exec_argv: list[str],
) -> str:
    """
    Render `chaos-terminal.service` without static unit-wide `NoNewPrivileges=true` so
    `HostSudoSupport` can enforce kernel `PR_SET_NO_NEW_PRIVS` per spawned session when
    `allowSudo == false` (default) while allowing opt-in `allowSudo == true` tabs on Linux.
    """
    wd_escaped = _systemd_escape_arg(str(working_dir))
    doctor_cmd = " ".join(_systemd_escape_arg(a) for a in doctor_argv)
    exec_cmd = " ".join(_systemd_escape_arg(a) for a in exec_argv)
    lines = [
        "[Unit]",
        "Description=ChaosTerminal Hardware-Locked mTLS 1.3 Workstation Daemon",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        f"WorkingDirectory={wd_escaped}",
        "UMask=0077",
        "KillMode=process",
        f"ExecStartPre={doctor_cmd}",
        f"ExecStart={exec_cmd}",
        "Restart=on-failure",
        "RestartSec=5",
        "TimeoutStopSec=15",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ]
    return "\n".join(lines)


def render_launchd_plist_bytes(
    *,
    working_dir: Path,
    exec_argv: list[str],
    log_dir: Path,
) -> bytes:
    payload = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": list(exec_argv),
        "WorkingDirectory": str(working_dir),
        "EnvironmentVariables": {
            "PATH": MACOS_DEFAULT_LAUNCHD_PATH,
        },
        "Umask": 0o077,  # decimal 63 -> strict owner-only 0600/0700 file creation
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ProcessType": "Interactive",
        "StandardOutPath": str(log_dir / "daemon-stdout.log"),
        "StandardErrorPath": str(log_dir / "daemon-stderr.log"),
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def render_windows_cmd_launcher(
    *,
    working_dir: Path,
    exec_argv: list[str],
) -> str:
    wd_str = _validate_clean_path_str(str(working_dir), "Windows working directory")
    if '"' in wd_str:
        raise ValueError(f"Windows working directory cannot contain literal double quotes: {wd_str!r}")
    for token in exec_argv:
        _validate_clean_path_str(token, "Windows launcher argument")
        if '"' in token:
            raise ValueError(f"Windows launcher argument cannot contain literal double quotes: {token!r}")
    quoted_tokens = [f'"{tok}"' if (" " in tok or "\t" in tok or not tok.startswith("-")) else tok for tok in exec_argv]
    cmd_line = " ".join(quoted_tokens)
    lines = [
        "@echo off",
        "setlocal",
        f'cd /d "{wd_str}"',
        cmd_line,
        "",
    ]
    return "\r\n".join(lines)


def build_windows_schtasks_create_argv(
    *,
    exec_argv: list[str],
    task_name: str = WINDOWS_TASK_NAME,
    launcher_cmd_path: Path | None = None,
) -> list[str]:
    for token in exec_argv:
        _validate_clean_path_str(token, "Windows task argument")
        if '"' in token:
            raise ValueError(f"Windows task argument cannot contain literal double quotes: {token!r}")
    quoted_tokens = [f'"{tok}"' if (" " in tok or "\t" in tok) else tok for tok in exec_argv]
    tr_command = " ".join(quoted_tokens)
    if len(tr_command) > 260 and launcher_cmd_path is not None:
        cmd_str = _validate_clean_path_str(str(launcher_cmd_path), "Windows launcher .cmd path")
        if '"' in cmd_str:
            raise ValueError(f"Windows launcher .cmd path cannot contain literal double quotes: {cmd_str!r}")
        tr_command = f'"{cmd_str}"' if (" " in cmd_str or "\t" in cmd_str) else cmd_str
    if len(tr_command) > 260:
        raise ValueError(
            f"Windows schtasks /TR command exceeds 261-character limit ({len(tr_command)} chars); "
            "place the daemon JAR and config in a shorter directory path."
        )
    return [
        "schtasks",
        "/Create",
        "/F",
        "/SC",
        "ONLOGON",
        "/RL",
        "LIMITED",
        "/TN",
        task_name,
        "/TR",
        tr_command,
    ]


def stop_persisted_cloudflared_tunnel(home_dir: Path | None = None) -> bool:
    """
    Terminate a detached `cloudflared` sidecar persisted by `ChaosDaemonMain` in
    `cloudflared-tunnel.json` ONLY during explicit `uninstall` (never during `install`,
    so in-place daemon upgrades preserve the live Quick Tunnel URL with zero rotation).
    """
    home = (home_dir or Path.home()).expanduser().resolve()
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip() if home_dir is None else ""
    state_dir = (
        Path(xdg_state).expanduser().resolve() / "chaos-terminal"
        if xdg_state
        else (home / ".local" / "state" / "chaos-terminal")
    )
    state_file = state_dir / "cloudflared-tunnel.json"
    log_file = state_dir / "cloudflared-tunnel.log"
    stopped = False
    try:
        if state_file.is_file() and not state_file.is_symlink():
            data = json.loads(state_file.read_text(encoding="utf-8"))
            pid = int(data.get("pid", -1))
            if pid > 1:
                is_cf = False
                proc_cmdline = Path(f"/proc/{pid}/cmdline")
                if proc_cmdline.is_file():
                    raw_cmd = proc_cmdline.read_bytes().replace(b"\x00", b" ").decode("utf-8", "ignore")
                    is_cf = "cloudflared" in raw_cmd.lower()
                elif os.name != "nt" and shutil.which("ps"):
                    ps_res = subprocess.run(
                        ["ps", "-p", str(pid), "-o", "comm="],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    is_cf = ps_res.returncode == 0 and "cloudflared" in ps_res.stdout.lower()
                elif os.name == "nt" and shutil.which("tasklist"):
                    tl_res = subprocess.run(
                        ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    is_cf = tl_res.returncode == 0 and "cloudflared" in tl_res.stdout.lower()
                if is_cf:
                    if os.name == "nt" and shutil.which("taskkill"):
                        subprocess.run(
                            ["taskkill", "/PID", str(pid), "/T", "/F"],
                            capture_output=True,
                            check=False,
                        )
                    else:
                        import signal as _sig

                        os.kill(pid, _sig.SIGTERM)
                    stopped = True
    except (OSError, ValueError, TypeError):
        pass
    finally:
        try:
            if not state_file.is_symlink():
                state_file.unlink(missing_ok=True)
            if not log_file.is_symlink():
                log_file.unlink(missing_ok=True)
        except OSError:
            pass
    return stopped


def resolve_service_path(target_os: str, home_dir: Path | None = None) -> Path:
    home = (home_dir or Path.home()).expanduser().resolve()
    if target_os == "linux":
        return resolve_config_base_dir(home_dir=home_dir) / "systemd" / "user" / SYSTEMD_SERVICE_NAME
    if target_os == "darwin":
        return home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"
    if target_os == "windows":
        return home / ".config" / "chaos-terminal" / f"{WINDOWS_TASK_NAME}.cmd"
    raise ValueError(f"Unsupported OS {target_os!r}")


def resolve_install_paths(target_os: str, home_dir: Path | None = None) -> dict[str, str]:
    """Return canonical daemon binary, config, vault, hook, and autostart service paths."""
    home = (home_dir or Path.home()).expanduser().resolve()
    persistent_jar = resolve_persistent_jar_path(target_os, home_dir=home_dir)
    config_dir = resolve_config_base_dir(home_dir=home_dir) / "chaos-terminal"
    vault_dir = config_dir / ".chaosterm-secrets"
    paths: dict[str, str] = {
        "os": target_os,
        "home_dir": str(home),
        "bin_dir": str(persistent_jar.parent),
        "persistent_jar": str(persistent_jar),
        "config_dir": str(config_dir),
        "vault_dir": str(vault_dir),
        "lock_properties": str(config_dir / "chaosterm-lock.properties"),
        "desktop_hook": str(config_dir / DESKTOP_HOOK_FILENAME),
        "service_file": str(resolve_service_path(target_os, home_dir=home_dir)),
    }
    if target_os == "darwin":
        paths["log_dir"] = str(home / ".local" / "state" / "chaos-terminal")
    elif target_os == "windows":
        appdata = os.environ.get("APPDATA", "").strip()
        win_appdata_cfg = (
            Path(appdata).expanduser().resolve() / "chaos-terminal"
            if (appdata and home_dir is None)
            else (home / "AppData" / "Roaming" / "chaos-terminal")
        )
        paths["windows_appdata_config_dir"] = str(win_appdata_cfg)
    return paths


def inspect_installed_service(
    target_os: str,
    service_path: Path,
    canonical_jar: Path,
) -> dict[str, object]:
    """Inspect an installed autostart definition for canonical JAR parity and systemd KillMode."""
    info: dict[str, object] = {
        "service_jar_matches_canonical": False,
        "kill_mode": None,
    }
    if not service_path.is_file():
        return info
    canonical_str = str(canonical_jar)
    try:
        if target_os == "linux":
            text = service_path.read_text(encoding="utf-8")
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if line.startswith("KillMode="):
                    info["kill_mode"] = line.split("=", 1)[1].strip()
                elif line.startswith("ExecStart="):
                    exec_val = line.split("=", 1)[1].strip()
                    try:
                        tokens = shlex.split(exec_val, posix=True)
                    except ValueError:
                        tokens = exec_val.split()
                    info["service_jar_matches_canonical"] = (
                        canonical_str in tokens or _systemd_escape_arg(canonical_str) in tokens
                    )
        elif target_os == "darwin":
            plist_data = plistlib.loads(service_path.read_bytes())
            prog_args = plist_data.get("ProgramArguments") or []
            info["service_jar_matches_canonical"] = canonical_str in [str(a) for a in prog_args]
        elif target_os == "windows":
            cmd_text = service_path.read_text(encoding="utf-8")
            for raw_line in cmd_text.splitlines():
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("@echo") or stripped.startswith("setlocal") or stripped.startswith("cd "):
                    continue
                try:
                    tokens = shlex.split(stripped, posix=False)
                except ValueError:
                    tokens = stripped.split()
                unquoted = [tok.strip('"') for tok in tokens]
                if canonical_str in unquoted:
                    info["service_jar_matches_canonical"] = True
                    break
    except (OSError, ValueError, plistlib.InvalidFileException):
        pass
    return info


def verify_existing_lock_and_secrets(
    *,
    target_os: str,
    home_dir: Path | None = None,
    explicit_config: Path | None = None,
    apply_permissions: bool = True,
) -> Path | None:
    """
    Audit existing external `chaosterm-lock.properties` and `.chaosterm-secrets/` directories
    without modifying their contents, ensuring upgrades preserve strict `0600`/`0700` (or
    Windows owner-ACL) security posture and hardware-lock bindings across OSes.
    Returns an auto-discovered external `chaosterm-lock.properties` path if found in
    Windows `%APPDATA%` when `explicit_config` is None.
    """
    home = (home_dir or Path.home()).expanduser().resolve()
    cfg_dirs: list[Path] = [resolve_config_base_dir(home_dir=home_dir) / "chaos-terminal"]
    appdata_dir: Path | None = None
    if target_os == "windows":
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata and home_dir is None:
            appdata_dir = Path(appdata).expanduser().resolve() / "chaos-terminal"
            if appdata_dir not in cfg_dirs:
                cfg_dirs.append(appdata_dir)
        win_dot_cfg = home / ".config" / "chaos-terminal"
        if win_dot_cfg not in cfg_dirs:
            cfg_dirs.append(win_dot_cfg)

    discovered_win_appdata_cfg: Path | None = None
    for cfg_dir in cfg_dirs:
        if cfg_dir.is_symlink():
            raise RuntimeError(f"Refusing symlinked ChaosTerminal config directory: {cfg_dir}")
        lock_file = cfg_dir / "chaosterm-lock.properties"
        if lock_file.is_symlink():
            raise RuntimeError(f"Refusing symlinked chaosterm-lock.properties: {lock_file}")
        if lock_file.is_file():
            if apply_permissions:
                _apply_owner_only_chmod(lock_file, 0o600)
            if (
                explicit_config is None
                and appdata_dir is not None
                and cfg_dir == appdata_dir
                and discovered_win_appdata_cfg is None
            ):
                discovered_win_appdata_cfg = lock_file

        secrets_dir = cfg_dir / ".chaosterm-secrets"
        if secrets_dir.is_symlink():
            raise RuntimeError(f"Refusing symlinked .chaosterm-secrets directory: {secrets_dir}")
        if secrets_dir.is_dir():
            if apply_permissions:
                ensure_private_dir(secrets_dir)
            for item in sorted(secrets_dir.iterdir(), key=lambda p: p.name):
                if item.is_symlink():
                    raise RuntimeError(f"Refusing symlinked secret file inside {secrets_dir}: {item}")
                if item.is_file() and apply_permissions:
                    _apply_owner_only_chmod(item, 0o600)

    return discovered_win_appdata_cfg


def _is_windows_schtask_running(
    schtasks_bin: str, task_name: str, *, timeout_seconds: float = 10.0
) -> bool:
    try:
        proc = subprocess.run(
            [schtasks_bin, "/Query", "/TN", task_name, "/FO", "LIST"],
            capture_output=True,
            text=True,
            timeout=max(0.5, float(timeout_seconds)),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    return any("running" in line.lower() for line in proc.stdout.splitlines() if "status:" in line.lower())


def _resolve_upgrade_probe_port(
    cli_port: int | None,
    daemon_props: Path | None,
    config_file: Path | None,
) -> int:
    if cli_port is not None and int(cli_port) > 0:
        return int(cli_port)
    for props_file in (daemon_props, config_file):
        if props_file is not None and props_file.is_file() and not props_file.is_symlink():
            try:
                parsed = _parse_java_properties_file(props_file)
            except Exception:
                continue
            for key in ("CHAOS_SERVER_PORT", "port", "serverPort", "chaosterm.port"):
                raw = parsed.get(key, "").strip()
                if raw.isdigit() and 1 <= int(raw) <= 65535:
                    return int(raw)
    return 9443


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Install, uninstall, or inspect user-level login autostart for the ChaosTerminal "
            "workstation daemon across Linux (systemd --user), macOS (LaunchAgents), and Windows (schtasks)."
        )
    )
    parser.add_argument(
        "action",
        nargs="?",
        default="install",
        choices=("install", "uninstall", "status", "upgrade"),
        help="Autostart lifecycle action to execute (defaults to 'install' when omitted).",
    )
    parser.add_argument(
        "--os",
        default="auto",
        choices=("auto", "linux", "darwin", "windows"),
        help="Target OS backend (default: auto-detect host OS).",
    )
    parser.add_argument(
        "--daemon-jar",
        "--jar",
        dest="daemon_jar",
        type=Path,
        help="Path to chaos-terminal-daemon.jar (--jar accepted as backward-compatible alias).",
    )
    parser.add_argument(
        "--no-copy-jar",
        action="store_true",
        help="Reference --daemon-jar in place instead of staging into a persistent user bin directory.",
    )
    parser.add_argument("--java-bin", type=Path, help="Explicit path to Java 17+ executable.")
    parser.add_argument(
        "--config",
        type=Path,
        help="Optional external 0600 chaosterm-lock.properties path (e.g. ~/.config/chaos-terminal/chaosterm-lock.properties).",
    )
    parser.add_argument(
        "--daemon-props",
        type=Path,
        help="Optional external 0600 daemon.properties operational tuning path.",
    )
    parser.add_argument(
        "--cloudflared-token-file",
        type=Path,
        help="Optional 0600 file containing Cloudflare Tunnel token (zero-argv secret passing).",
    )
    parser.add_argument("--port", type=int, help="Override mTLS TCP port (1..65535).")
    parser.add_argument(
        "--mode",
        default=None,
        choices=("default", "lan-only", "internet-tunnel", "tunnel-only"),
        help="Network listener mode for the daemon (preserves existing systemd unit mode when omitted).",
    )
    parser.add_argument(
        "--migrate-embedded-lock",
        action="store_true",
        help="Extract embedded mTLS keystore and chaosterm-lock.properties from existing canonical JAR into ~/.config/chaos-terminal/ (0600) if absent.",
    )
    parser.add_argument("--no-beacon", action="store_true", help="Disable encrypted rendezvous beacon publishing.")
    parser.add_argument(
        "--install-shell-hook",
        action="store_true",
        help="Opt in to adding desktop-terminal-hook.sh sourcing to ~/.bashrc on clean POSIX machines.",
    )
    parser.add_argument(
        "--home-dir",
        type=Path,
        help="Override user home directory for staging/testing service unit paths.",
    )
    parser.add_argument(
        "--skip-doctor-preflight",
        action="store_true",
        help="Skip running `--doctor --quiet --offline` immediately before activating autostart.",
    )
    parser.add_argument(
        "--no-activate",
        action="store_true",
        help="Write the 0600 unit/plist/cmd file without invoking systemctl / launchctl / schtasks.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the rendered autostart definition / commands without modifying the system.",
    )
    parser.add_argument(
        "--print-install-paths",
        "--print-paths",
        dest="print_install_paths",
        action="store_true",
        help="Print canonical daemon binary, config, secrets, and service paths as JSON and exit.",
    )
    parser.add_argument(
        "--expected-sha256",
        type=str,
        default=None,
        help="Expected 64-char hex SHA-256 digest of candidate daemon JAR before supervised upgrade swap.",
    )
    parser.add_argument(
        "--jar-signature",
        type=Path,
        default=None,
        help="Optional detached signature file for candidate daemon JAR verification.",
    )
    parser.add_argument(
        "--jar-pubkey",
        type=Path,
        default=None,
        help="Optional PEM public key paired with --jar-signature for detached JAR verification.",
    )
    parser.add_argument(
        "--health-probe-timeout",
        type=float,
        default=5.0,
        help="Health-probe timeout in seconds for supervised upgrade auto-rollback (default: 5.0).",
    )
    parser.add_argument(
        "--probe-port",
        action="store_true",
        help="Also probe loopback TCP readiness port during supervised upgrade.",
    )
    parser.add_argument(
        "--expected-version",
        default=None,
        help="Optional expected CalVer daemon version asserted by post-upgrade readiness probe.",
    )
    parser.add_argument(
        "--skip-spki-pin-guard",
        action="store_true",
        help="Skip pre/post SPKI pin-preservation verification during supervised upgrade (not recommended).",
    )
    parser.add_argument(
        "--client-cert-pem",
        type=Path,
        default=None,
        help="Optional paired client leaf cert PEM for live mTLS 1.3 GET /health SPKI verification.",
    )
    parser.add_argument(
        "--client-key-pem",
        type=Path,
        default=None,
        help="Optional paired client private key PEM paired with --client-cert-pem.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output for status / path inspection commands.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parent.parent

    with _private_umask():
        try:
            if args.home_dir is not None:
                args.home_dir = normalize_cli_path(args.home_dir)
            target_os = detect_target_os(args.os)
            home = (args.home_dir or Path.home()).expanduser().resolve()
            service_path = resolve_service_path(target_os, home_dir=args.home_dir)

            if args.print_install_paths:
                install_paths = resolve_install_paths(target_os, home_dir=args.home_dir)
                print(json.dumps(install_paths, indent=2))
                return 0

            if args.action == "status":
                exists = service_path.is_file()
                install_paths = resolve_install_paths(target_os, home_dir=args.home_dir)
                canonical_jar = Path(install_paths["persistent_jar"])
                jar_exists = canonical_jar.is_file()
                lock_exists = Path(install_paths["lock_properties"]).is_file()
                if not lock_exists and target_os == "windows" and "windows_appdata_config_dir" in install_paths:
                    lock_exists = (Path(install_paths["windows_appdata_config_dir"]) / "chaosterm-lock.properties").is_file()
                svc_info = inspect_installed_service(target_os, service_path, canonical_jar)
                runtime_state: str | None = None

                if target_os in ("linux", "darwin"):
                    if not args.dry_run and not args.no_activate:
                        if target_os == "linux" and shutil.which("systemctl"):
                            proc = subprocess.run(
                                ["systemctl", "--user", "is-active", SYSTEMD_SERVICE_NAME],
                                capture_output=True,
                                text=True,
                                check=False,
                            )
                            runtime_state = proc.stdout.strip() or "inactive"
                        elif target_os == "darwin" and shutil.which("launchctl"):
                            uid = os.getuid() if hasattr(os, "getuid") else 0
                            proc = subprocess.run(
                                ["launchctl", "print", f"gui/{uid}/{LAUNCHD_LABEL}"],
                                capture_output=True,
                                text=True,
                                check=False,
                            )
                            runtime_state = "loaded" if proc.returncode == 0 else "not-loaded"
                    if args.json:
                        payload = {
                            **install_paths,
                            "installed": exists,
                            "jar_exists": jar_exists,
                            "lock_exists": lock_exists,
                            "service_jar_matches_canonical": svc_info["service_jar_matches_canonical"],
                            "kill_mode": svc_info["kill_mode"],
                            "runtime_state": runtime_state,
                        }
                        print(json.dumps(payload, indent=2))
                        return 0
                    print(f"[install-autostart] OS={target_os} unit={service_path} installed={exists}")
                    print(
                        f"[install-autostart] canonical_jar={canonical_jar} jar_exists={jar_exists} "
                        f"config_dir={install_paths['config_dir']} lock_exists={lock_exists}"
                    )
                    if exists:
                        extra_km = f" kill_mode={svc_info['kill_mode']}" if target_os == "linux" else ""
                        print(
                            f"[install-autostart] service_jar_matches_canonical="
                            f"{svc_info['service_jar_matches_canonical']}{extra_km}"
                        )
                    if runtime_state is not None:
                        label = "systemctl --user state" if target_os == "linux" else "launchctl state"
                        print(f"[install-autostart] {label}: {runtime_state}")
                    return 0

                if not args.dry_run and not args.no_activate and shutil.which("schtasks"):
                    proc = subprocess.run(
                        ["schtasks", "/Query", "/TN", WINDOWS_TASK_NAME],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    runtime_state = "registered" if proc.returncode == 0 else "not-registered"
                if args.json:
                    payload = {
                        **install_paths,
                        "installed": exists,
                        "jar_exists": jar_exists,
                        "lock_exists": lock_exists,
                        "service_jar_matches_canonical": svc_info["service_jar_matches_canonical"],
                        "task": WINDOWS_TASK_NAME,
                        "runtime_state": runtime_state,
                    }
                    print(json.dumps(payload, indent=2))
                    return 0
                state_suffix = f" state={runtime_state}" if runtime_state is not None else ""
                print(
                    f"[install-autostart] OS=windows launcher={service_path} installed={exists} "
                    f"task={WINDOWS_TASK_NAME}{state_suffix}"
                )
                print(
                    f"[install-autostart] canonical_jar={canonical_jar} jar_exists={jar_exists} "
                    f"config_dir={install_paths['config_dir']} lock_exists={lock_exists}"
                )
                if exists:
                    print(
                        f"[install-autostart] service_jar_matches_canonical="
                        f"{svc_info['service_jar_matches_canonical']}"
                    )
                return 0

            if args.action == "uninstall":
                if args.dry_run:
                    print(f"[install-autostart] DRY-RUN uninstall for OS={target_os} ({service_path})")
                    return 0
                if target_os == "linux":
                    if not args.no_activate and shutil.which("systemctl"):
                        subprocess.run(
                            ["systemctl", "--user", "disable", "--now", SYSTEMD_SERVICE_NAME],
                            capture_output=True,
                            check=False,
                        )
                    retire_legacy_systemd_units(service_path.parent, activate=not args.no_activate)
                    service_path.unlink(missing_ok=True)
                    if not args.no_activate and shutil.which("systemctl"):
                        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, check=False)
                elif target_os == "darwin":
                    if not args.no_activate and shutil.which("launchctl") and hasattr(os, "getuid"):
                        subprocess.run(
                            ["launchctl", "bootout", f"gui/{os.getuid()}", str(service_path)],
                            capture_output=True,
                            check=False,
                        )
                    retire_legacy_launchd_plists(service_path.parent, activate=not args.no_activate)
                    service_path.unlink(missing_ok=True)
                elif target_os == "windows":
                    if not args.no_activate and shutil.which("schtasks"):
                        subprocess.run(
                            ["schtasks", "/Delete", "/F", "/TN", WINDOWS_TASK_NAME],
                            capture_output=True,
                            check=False,
                        )
                    retire_legacy_windows_autostart(service_path.parent, activate=not args.no_activate)
                    service_path.unlink(missing_ok=True)
                if not args.no_activate:
                    stop_persisted_cloudflared_tunnel(home_dir=args.home_dir)
                print(f"[install-autostart] Removed autostart configuration for {target_os}.")
                return 0

            if args.action == "upgrade":
                if args.java_bin is not None:
                    args.java_bin = normalize_cli_path(args.java_bin)
                java_bin = resolve_java_binary(args.java_bin)
                raw_jar = (
                    normalize_cli_path(args.daemon_jar).expanduser()
                    if args.daemon_jar is not None
                    else (repo_root / "chaos-server" / "target" / PERSISTENT_JAR_FILENAME)
                )
                raw_cfg = normalize_cli_path(args.config).expanduser() if args.config else None
                raw_props = normalize_cli_path(args.daemon_props).expanduser() if args.daemon_props else None
                raw_sig = normalize_cli_path(args.jar_signature).expanduser() if args.jar_signature else None
                raw_pub = normalize_cli_path(args.jar_pubkey).expanduser() if args.jar_pubkey else None
                for raw_p, flag_name in (
                    (raw_jar, "--daemon-jar"),
                    (raw_cfg, "--config"),
                    (raw_props, "--daemon-props"),
                    (raw_sig, "--jar-signature"),
                    (raw_pub, "--jar-pubkey"),
                ):
                    if raw_p is not None and raw_p.is_symlink():
                        raise RuntimeError(f"{flag_name} must be a regular non-symlinked file: {raw_p}")

                source_daemon_jar = raw_jar.resolve()
                cfg_file = raw_cfg.resolve() if raw_cfg is not None else None
                if cfg_file is None:
                    install_paths_upg = resolve_install_paths(target_os, home_dir=args.home_dir)
                    cand_locks = [Path(install_paths_upg["lock_properties"])]
                    if target_os == "windows" and "windows_appdata_config_dir" in install_paths_upg:
                        cand_locks.append(
                            Path(install_paths_upg["windows_appdata_config_dir"]) / "chaosterm-lock.properties"
                        )
                    for cand_lock in cand_locks:
                        if cand_lock.is_symlink() or cand_lock.parent.is_symlink():
                            raise RuntimeError(f"Discovered lock config must not be a symlink: {cand_lock}")
                        if cand_lock.is_file():
                            cfg_file = cand_lock.resolve()
                            break
                props_file = raw_props.resolve() if raw_props is not None else None
                sig_file = raw_sig.resolve() if raw_sig is not None else None
                pub_file = raw_pub.resolve() if raw_pub is not None else None

                if args.dry_run:
                    verified_sha = verify_daemon_jar_integrity(
                        source_daemon_jar,
                        expected_sha256=args.expected_sha256,
                        signature_path=sig_file,
                        public_key_path=pub_file,
                    )
                    dest_jar = resolve_persistent_jar_path(target_os, home_dir=args.home_dir)
                    dry_payload = {
                        "dry_run": True,
                        "upgraded": False,
                        "rolled_back": False,
                        "candidate_jar": str(source_daemon_jar),
                        "candidate_sha256": verified_sha,
                        "target_jar": str(dest_jar),
                    }
                    if args.json:
                        print(json.dumps(dry_payload, indent=2))
                    else:
                        print(
                            f"[install-autostart] DRY-RUN upgrade verified sha256={verified_sha} -> {dest_jar}"
                        )
                    return 0

                def _pre_swap_stop_windows(_jar_path: Path) -> None:
                    if args.no_activate or target_os != "windows":
                        return
                    schtasks_bin_local = shutil.which("schtasks")
                    if schtasks_bin_local:
                        for task_name in (WINDOWS_TASK_NAME, *LEGACY_WINDOWS_TASK_NAMES):
                            if _is_windows_schtask_running(schtasks_bin_local, task_name):
                                subprocess.run(
                                    [schtasks_bin_local, "/End", "/TN", task_name],
                                    capture_output=True,
                                    timeout=30,
                                    check=False,
                                )
                                stop_deadline = time.monotonic() + 10.0
                                while time.monotonic() < stop_deadline:
                                    rem_stop = max(0.5, min(10.0, stop_deadline - time.monotonic()))
                                    if not _is_windows_schtask_running(
                                        schtasks_bin_local, task_name, timeout_seconds=rem_stop
                                    ):
                                        break
                                    time.sleep(0.2)

                def _restart_service(_jar_path: Path) -> None:
                    if args.no_activate:
                        return
                    if target_os == "linux" and shutil.which("systemctl"):
                        subprocess.run(
                            ["systemctl", "--user", "restart", SYSTEMD_SERVICE_NAME],
                            timeout=30,
                            check=True,
                        )
                    elif target_os == "darwin" and shutil.which("launchctl") and hasattr(os, "getuid"):
                        subprocess.run(
                            ["launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{LAUNCHD_LABEL}"],
                            timeout=30,
                            check=True,
                        )
                    elif target_os == "windows" and shutil.which("schtasks"):
                        subprocess.run(
                            ["schtasks", "/Run", "/TN", WINDOWS_TASK_NAME],
                            timeout=30,
                            check=True,
                        )

                effective_port = _resolve_upgrade_probe_port(args.port, props_file, cfg_file)
                raw_client_cert = (
                    normalize_cli_path(args.client_cert_pem).expanduser() if args.client_cert_pem else None
                )
                raw_client_key = (
                    normalize_cli_path(args.client_key_pem).expanduser() if args.client_key_pem else None
                )
                if (raw_client_cert is None) != (raw_client_key is None):
                    raise RuntimeError("Both --client-cert-pem and --client-key-pem must be provided together.")
                for raw_pem, flag_name in (
                    (raw_client_cert, "--client-cert-pem"),
                    (raw_client_key, "--client-key-pem"),
                ):
                    if raw_pem is not None and raw_pem.is_symlink():
                        raise RuntimeError(f"{flag_name} must be a regular non-symlinked file: {raw_pem}")
                client_cert_pem = raw_client_cert.resolve() if raw_client_cert is not None else None
                client_key_pem = raw_client_key.resolve() if raw_client_key is not None else None
                live_spki_probe = (
                    (
                        lambda _jar_path: probe_live_tls_server_spki_sha256(
                            "127.0.0.1",
                            effective_port,
                            client_cert_pem=client_cert_pem,
                            client_key_pem=client_key_pem,
                            timeout_seconds=args.health_probe_timeout,
                        )
                    )
                    if (client_cert_pem is not None and client_key_pem is not None)
                    else None
                )

                result = supervised_upgrade_daemon_jar(
                    source_jar=source_daemon_jar,
                    target_os=target_os,
                    java_bin=java_bin,
                    home_dir=args.home_dir,
                    config_file=cfg_file,
                    daemon_props=props_file,
                    expected_sha256=args.expected_sha256,
                    signature_path=sig_file,
                    public_key_path=pub_file,
                    port=effective_port,
                    probe_port=args.probe_port,
                    probe_timeout_seconds=args.health_probe_timeout,
                    pre_swap_callback=_pre_swap_stop_windows if not args.no_activate else None,
                    restart_callback=_restart_service if not args.no_activate else None,
                    verify_spki_pin=not args.skip_spki_pin_guard,
                    live_spki_probe_fn=live_spki_probe,
                    expected_version=args.expected_version,
                )
                if args.json:
                    print(json.dumps(result, indent=2))
                else:
                    print(
                        f"[install-autostart] upgrade={result['upgraded']} rolled_back={result['rolled_back']} "
                        f"restored_healthy={result['restored_healthy']} reason={result['reason']}"
                    )
                return 0 if result["upgraded"] else 2

            # action == "install"
            if args.java_bin is not None:
                args.java_bin = normalize_cli_path(args.java_bin)
            java_bin = resolve_java_binary(args.java_bin)
            source_daemon_jar = (
                normalize_cli_path(args.daemon_jar).expanduser().resolve()
                if args.daemon_jar is not None
                else resolve_default_daemon_jar(repo_root)
            )
            if not args.dry_run and not source_daemon_jar.is_file():
                raise RuntimeError(
                    f"Daemon JAR not found at {source_daemon_jar}. Build with `mvn -B -ntp clean package` or pass --daemon-jar."
                )

            raw_cfg = normalize_cli_path(args.config).expanduser() if args.config else None
            raw_props = normalize_cli_path(args.daemon_props).expanduser() if args.daemon_props else None
            raw_token = (
                normalize_cli_path(args.cloudflared_token_file).expanduser()
                if args.cloudflared_token_file
                else None
            )
            for raw_secret, flag_name in (
                (raw_cfg, "--config"),
                (raw_props, "--daemon-props"),
                (raw_token, "--cloudflared-token-file"),
            ):
                if raw_secret is not None and not args.dry_run and raw_secret.is_symlink():
                    raise RuntimeError(f"{flag_name} must exist as a regular non-symlinked 0600 file: {raw_secret}")

            cfg_file = raw_cfg.resolve() if raw_cfg is not None else None
            props_file = raw_props.resolve() if raw_props is not None else None
            token_file = raw_token.resolve() if raw_token is not None else None

            effective_mode = (
                args.mode
                if args.mode is not None
                else (detect_existing_systemd_mode(service_path) if target_os == "linux" else None)
                or "default"
            )
            if args.migrate_embedded_lock and not args.dry_run:
                canonical_jar = resolve_persistent_jar_path(target_os, home_dir=args.home_dir)
                cfg_dir_for_mig = Path(resolve_install_paths(target_os, home_dir=args.home_dir)["config_dir"])
                mig_res = migrate_embedded_lock_from_jar(canonical_jar, cfg_dir_for_mig)
                if mig_res.get("migrated") and cfg_file is None:
                    cfg_file = Path(mig_res["lock_path"])

            discovered_win_cfg = verify_existing_lock_and_secrets(
                target_os=target_os,
                home_dir=args.home_dir,
                explicit_config=cfg_file,
                apply_permissions=not args.dry_run,
            )
            if cfg_file is None and discovered_win_cfg is not None:
                cfg_file = discovered_win_cfg

            for secret_file, flag_name in (
                (cfg_file, "--config"),
                (props_file, "--daemon-props"),
                (token_file, "--cloudflared-token-file"),
            ):
                if secret_file is not None and not args.dry_run:
                    if not secret_file.is_file() or secret_file.is_symlink():
                        raise RuntimeError(f"{flag_name} must exist as a regular non-symlinked 0600 file: {secret_file}")
                    if (
                        os.name != "nt"
                        and platform.system().lower() != "windows"
                        and (secret_file.stat().st_mode & 0o077) != 0
                    ):
                        raise RuntimeError(
                            f"{flag_name} {secret_file} has group/other permissions enabled; run `chmod 600 {shlex.quote(str(secret_file))}`."
                        )

            if not args.dry_run and not args.skip_doctor_preflight:
                preflight_doctor_argv, _ = build_daemon_command_lists(
                    java_bin=java_bin,
                    daemon_jar=source_daemon_jar,
                    config_file=cfg_file,
                    daemon_props=props_file,
                    cloudflared_token_file=token_file,
                    port=args.port,
                    mode=effective_mode,
                    no_beacon=args.no_beacon,
                )
                preflight = subprocess.run(
                    preflight_doctor_argv,
                    cwd=str(source_daemon_jar.parent),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if preflight.returncode != 0:
                    detail = (preflight.stderr or preflight.stdout).strip()
                    raise RuntimeError(
                        f"Daemon `--doctor --quiet --offline` preflight failed with exit {preflight.returncode}"
                        + (f": {detail}" if detail else ".")
                    )

            win_task_was_running = False
            schtasks_bin = (
                shutil.which("schtasks")
                if (target_os == "windows" and not args.dry_run and not args.no_activate)
                else None
            )
            if schtasks_bin and not args.no_copy_jar:
                dest_win_jar = resolve_persistent_jar_path("windows", home_dir=args.home_dir)
                candidate_tasks = (
                    (WINDOWS_TASK_NAME, *LEGACY_WINDOWS_TASK_NAMES)
                    if dest_win_jar.exists()
                    else LEGACY_WINDOWS_TASK_NAMES
                )
                for candidate_task in candidate_tasks:
                    if _is_windows_schtask_running(schtasks_bin, candidate_task):
                        win_task_was_running = True
                        subprocess.run(
                            [schtasks_bin, "/End", "/TN", candidate_task],
                            capture_output=True,
                            check=False,
                        )

            if args.no_copy_jar:
                effective_daemon_jar = source_daemon_jar
            elif args.dry_run:
                effective_daemon_jar = resolve_persistent_jar_path(target_os, home_dir=args.home_dir)
            else:
                effective_daemon_jar = stage_persistent_daemon_jar(
                    source_daemon_jar,
                    target_os,
                    home_dir=args.home_dir,
                )

            linux_error_file: Path | None = None
            if target_os == "linux":
                state_dir = home / ".local" / "state" / "chaos-terminal"
                if not args.dry_run:
                    ensure_private_dir(state_dir)
                linux_error_file = state_dir / "hs_err_pid%p.log"

            doctor_argv, exec_argv = build_daemon_command_lists(
                java_bin=java_bin,
                daemon_jar=effective_daemon_jar,
                config_file=cfg_file,
                daemon_props=props_file,
                cloudflared_token_file=token_file,
                port=args.port,
                mode=effective_mode,
                no_beacon=args.no_beacon,
                error_file_path=linux_error_file,
            )
            working_dir = effective_daemon_jar.parent

            if target_os in ("linux", "darwin") and not args.dry_run:
                deploy_desktop_terminal_hook(home_dir=args.home_dir)
                migrate_or_install_bashrc_hook(
                    home_dir=args.home_dir,
                    opt_in_install=args.install_shell_hook,
                )

            if target_os == "linux":
                unit_text = render_systemd_user_unit(
                    working_dir=working_dir,
                    doctor_argv=doctor_argv,
                    exec_argv=exec_argv,
                )
                if args.dry_run:
                    sys.stdout.write(unit_text)
                    return 0
                ensure_private_dir(service_path.parent)
                systemctl_bin = shutil.which("systemctl") if not args.no_activate else None
                staged_dropins: list[Path] = []
                main_was_active = False
                try:
                    if systemctl_bin:
                        candidate_units = [SYSTEMD_SERVICE_NAME, *list_legacy_systemd_unit_names(service_path.parent)]
                        active_units = [u for u in candidate_units if is_systemd_unit_active(systemctl_bin, u)]
                        main_was_active = SYSTEMD_SERVICE_NAME in active_units
                        if active_units:
                            staged_dropins = stage_and_verify_runtime_killmode_dropins(
                                service_path.parent,
                                systemctl_bin,
                                active_units,
                            )
                    retire_legacy_systemd_units(service_path.parent, activate=not args.no_activate)
                    atomic_write_private_bytes(service_path, unit_text.encode("utf-8"))
                    if systemctl_bin:
                        subprocess.run([systemctl_bin, "--user", "daemon-reload"], check=True)
                        subprocess.run([systemctl_bin, "--user", "enable", "--now", SYSTEMD_SERVICE_NAME], check=True)
                        if main_was_active:
                            subprocess.run([systemctl_bin, "--user", "restart", SYSTEMD_SERVICE_NAME], check=True)
                finally:
                    if staged_dropins:
                        cleanup_runtime_killmode_dropins(staged_dropins, systemctl_bin)
                print(f"[install-autostart] Installed 0600 systemd user service: {service_path}")
                return 0

            if target_os == "darwin":
                log_dir = home / ".local" / "state" / "chaos-terminal"
                plist_bytes = render_launchd_plist_bytes(
                    working_dir=working_dir,
                    exec_argv=exec_argv,
                    log_dir=log_dir,
                )
                if args.dry_run:
                    sys.stdout.write(plist_bytes.decode("utf-8"))
                    return 0
                ensure_private_dir(log_dir)
                ensure_private_dir(service_path.parent)
                retire_legacy_launchd_plists(service_path.parent, activate=not args.no_activate)
                atomic_write_private_bytes(service_path, plist_bytes)
                if not args.no_activate and shutil.which("launchctl") and hasattr(os, "getuid"):
                    uid = os.getuid()
                    subprocess.run(["launchctl", "bootout", f"gui/{uid}", str(service_path)], capture_output=True, check=False)
                    subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(service_path)], check=True)
                print(f"[install-autostart] Installed 0600 macOS LaunchAgent plist: {service_path}")
                return 0

            # target_os == "windows"
            cmd_launcher_text = render_windows_cmd_launcher(
                working_dir=working_dir,
                exec_argv=exec_argv,
            )
            schtasks_argv = build_windows_schtasks_create_argv(
                exec_argv=exec_argv,
                launcher_cmd_path=service_path,
            )
            if args.dry_run:
                print(" ".join(schtasks_argv))
                return 0
            ensure_private_dir(service_path.parent)
            retire_legacy_windows_autostart(service_path.parent, activate=not args.no_activate)
            atomic_write_private_bytes(service_path, cmd_launcher_text.encode("utf-8"))
            if not args.no_activate:
                subprocess.run(schtasks_argv, check=True)
                if win_task_was_running and schtasks_bin:
                    subprocess.run([schtasks_bin, "/Run", "/TN", WINDOWS_TASK_NAME], capture_output=True, check=False)
            print(
                f"[install-autostart] Installed Windows launcher {service_path} and task: {WINDOWS_TASK_NAME}"
            )
            return 0

        except (ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
            print(f"[install-autostart] ERROR: {exc}", file=sys.stderr)
            return 2


if __name__ == "__main__":
    raise SystemExit(main())
