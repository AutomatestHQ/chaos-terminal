#!/usr/bin/env python3
"""
provision_and_lock.py — Ephemeral-CA-Free ECDSA P-256 mTLS Provisioner & Hardware-Lock Sealer.

Consumes the redacted `=== CHAOSTERMINAL LOCK BUNDLE ===` produced by
`scripts/chaos_phone_fingerprint.py`, generates a 1-to-1 paired ECDSA P-256 (secp256r1)
Server PKCS#12 keystore (`chaos-server-mtls.p12`) and Client PKCS#12 keystore
(`android-client-mtls.p12`) with independent 256-bit random passwords, extracts
exact leaf SubjectPublicKeyInfo (SPKI) SHA-256 digests matching Java
`cert.getPublicKey().getEncoded()` byte-for-byte, seals `chaosterm-lock.properties`
atomically under `umask 077` (`0600` files, `fsync` + `os.replace`, zero tracked
`AndroidManifest.xml` mutation — RETRO-CARBON-16), prints the Android APK signing
keystore SHA-1 / SHA-256 fingerprints for OIDC OAuth setup, and triggers the
locked `.jar` + signed `.apk` build.

Signer Continuity & Android 8+ SSAID Warning:
  On Android 8.0+ (API 26+), `Settings.Secure.ANDROID_ID` (SSAID) is cryptographically
  scoped per `(APK release signing key, user, device)`. Rotating `android-release-signing.p12`
  (`--rotate-apk-keystore`) or migrating to a new release signer changes `ANDROID_ID` and
  invalidates prior `ALLOWED_PHONE_DEVICE_HASH` pins. Use `--phone-diagnostic-code
  <XXXX-XXXX-XXXX-XXXX>` (from `PhoneDeviceGuard`'s lock card) to re-seal
  `ALLOWED_PHONE_DEVICE_HASH` directly without re-entering raw ADB hardware fields.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from typing import Iterator

BUNDLE_BEGIN_MARKER = "=== CHAOSTERMINAL LOCK BUNDLE ==="
BUNDLE_END_MARKER = "=== END CHAOSTERMINAL LOCK BUNDLE ==="
_BUNDLE_BANNER_RE = re.compile(
    r"===\s*(?:CHAOSTERMINAL|CHAOS-[A-Z-]+)\s+LOCK BUNDLE\s*===\s*(.*?)\s*===\s*END\s+(?:CHAOSTERMINAL|CHAOS-[A-Z-]+)\s+LOCK BUNDLE\s*===",
    re.DOTALL,
)

DEFAULT_PACKAGE_NAME = "io.shafthq.chaosterm.android"
DEFAULT_SERVER_PORT = 9443
EXPECTED_PBKDF2_ITERATIONS = 210_000
PBKDF2_MIN_ITERATIONS = 210_000
PBKDF2_MAX_ITERATIONS = 2_000_000
MAX_ALLOWLIST_HASHES = 16

SERVER_ALIAS = "chaos-server"
CLIENT_ALIAS = "android-client"
APK_SIGNING_ALIAS = "chaosterm-release"

_COMMON_NAME_RE = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")
_DNS_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_PROP_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_DIAGNOSTIC_CODE_RE = re.compile(r"^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$")
MIN_SUPPORTED_JDK_MAJOR = 17
APK_BACKUP_RECEIPT_FILENAME = "android-release-signing.backup.json"


@dataclass(frozen=True)
class LeafKeystoreArtifact:
    keystore_path: Path
    keystore_password: str
    alias: str
    cert_der: bytes
    spki_der: bytes
    spki_sha256_hex: str
    cert_sha256_colon: str


@dataclass(frozen=True)
class ApkSigningIdentity:
    keystore_path: Path
    keystore_password: str
    alias: str
    sha1_colon: str
    sha256_colon: str
    created_new: bool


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


_UNSAFE_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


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
        grant = f"{principal}:(OI)(CI)(F)" if target.is_dir() else f"{principal}:(F)"
        acl = subprocess.run(
            [icacls_bin, str(target), "/inheritance:r", "/grant:r", grant],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
        if acl.returncode != 0:
            kind = "directory" if target.is_dir() else "file"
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


def _apply_owner_only_chmod(target: Path, mode: int) -> None:
    if os.name == "nt":
        _apply_windows_owner_only_acl(target)
        return
    safe_mode = 0o700 if (int(mode) & 0o100) else 0o600
    try:
        os.chmod(target, safe_mode)
    except OSError:
        pass


def ensure_private_dir(path: Path) -> Path:
    """Create a private 0700 directory (refusing symlinks)."""
    if path.is_symlink():
        raise RuntimeError(f"Refusing to use symlinked secrets/config directory: {path}")
    with _private_umask():
        _mkdir_private_parents(path)
    return path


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


def write_private_bytes(path: Path, payload: bytes) -> None:
    """
    Atomically write private 0600 bytes via `umask 077`, `O_CREAT | O_EXCL` sibling temp file,
    `os.fsync()`, and `os.replace()` (RETRO-CARBON-16).
    """
    if path.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlinked secret file: {path}")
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
            _apply_owner_only_chmod(tmp_path, 0o600)
            os.replace(tmp_path, path)
            _apply_owner_only_chmod(path, 0o600)
            _fsync_parent_dir(parent)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise


def write_private_text(path: Path, text: str) -> None:
    write_private_bytes(path, text.encode("utf-8"))


def format_colon_fingerprint(digest_bytes: bytes) -> str:
    """Format digest bytes as uppercase AA:BB:CC:... matching `keytool -list -v` and OIDC Provider Console."""
    return ":".join(f"{b:02X}" for b in digest_bytes)


def validate_x509_common_name(common_name: str) -> str:
    cleaned = common_name.strip()
    if not _COMMON_NAME_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid X.509 Common Name {common_name!r}: expected 1-64 characters in [A-Za-z0-9._ -] "
            "(no commas, slashes, quotes, equals, or control characters)."
        )
    return cleaned


def validate_and_normalize_san_spec(san_spec: str | None) -> tuple[str | None, str]:
    """
    Validate `san_spec` (`ip:<addr>,dns:<hostname>`) against X.509 / OpenSSL config injection,
    returning `(normalized_keytool_san_or_none, openssl_subject_alt_name_line)`.
    """
    if san_spec is None or not san_spec.strip():
        return None, ""
    keytool_tokens: list[str] = []
    openssl_tokens: list[str] = []
    for raw_item in san_spec.split(","):
        item = raw_item.strip()
        if ":" not in item:
            raise ValueError(f"Invalid SAN entry {item!r}: expected 'ip:<address>' or 'dns:<hostname>'.")
        kind_raw, value_raw = item.split(":", 1)
        kind = kind_raw.strip().lower()
        val = value_raw.strip()
        if kind == "ip":
            normalized_ip = str(ipaddress.ip_address(val))
            keytool_tokens.append(f"ip:{normalized_ip}")
            openssl_tokens.append(f"IP:{normalized_ip}")
        elif kind == "dns":
            if len(val) > 253 or not _DNS_HOSTNAME_RE.fullmatch(val):
                raise ValueError(f"Invalid SAN DNS hostname {val!r}.")
            keytool_tokens.append(f"dns:{val}")
            openssl_tokens.append(f"DNS:{val}")
        else:
            raise ValueError(f"Unsupported SAN type {kind!r} in {item!r} (expected 'ip' or 'dns').")
    return ",".join(keytool_tokens), f"subjectAltName = {','.join(openssl_tokens)}\n"


def _read_asn1_der_tlv(buf: bytes, offset: int = 0) -> tuple[int, bytes, bytes, int]:
    """Minimal deterministic ASN.1 DER TLV reader (zero external dependencies)."""
    if offset >= len(buf):
        raise ValueError("Truncated ASN.1 DER buffer while reading tag.")
    tag = buf[offset]
    pos = offset + 1
    if (tag & 0x1F) == 0x1F:
        while pos < len(buf) and (buf[pos] & 0x80):
            pos += 1
        pos += 1
    if pos >= len(buf):
        raise ValueError("Truncated ASN.1 DER buffer while reading length.")
    length_byte = buf[pos]
    pos += 1
    if (length_byte & 0x80) == 0:
        length = length_byte
    else:
        num_len_bytes = length_byte & 0x7F
        if num_len_bytes == 0 or num_len_bytes > 4 or (pos + num_len_bytes) > len(buf):
            raise ValueError("Invalid or indefinite ASN.1 DER length encoding in X.509 certificate.")
        length = int.from_bytes(buf[pos : pos + num_len_bytes], "big")
        pos += num_len_bytes
    end = pos + length
    if end > len(buf):
        raise ValueError("Truncated ASN.1 DER value payload in X.509 certificate.")
    return tag, buf[offset:end], buf[pos:end], end


def extract_x509_spki_der(cert_der: bytes) -> bytes:
    """
    Extract exact RFC 5280 SubjectPublicKeyInfo DER bytes from an X.509 DER certificate.
    Matches Java `cert.getPublicKey().getEncoded()` byte-for-byte.
    """
    cert_tag, _, cert_body, cert_end = _read_asn1_der_tlv(cert_der, 0)
    if cert_tag != 0x30 or cert_end != len(cert_der):
        raise ValueError("Input is not a valid single ASN.1 DER X.509 Certificate SEQUENCE.")

    tbs_tag, _, tbs_body, _ = _read_asn1_der_tlv(cert_body, 0)
    if tbs_tag != 0x30:
        raise ValueError("Invalid X.509 TBSCertificate SEQUENCE tag.")

    fields: list[tuple[int, bytes]] = []
    cursor = 0
    while cursor < len(tbs_body):
        f_tag, f_raw, _, cursor = _read_asn1_der_tlv(tbs_body, cursor)
        fields.append((f_tag, f_raw))

    if not fields:
        raise ValueError("Empty X.509 TBSCertificate.")

    spki_index = 6 if fields[0][0] == 0xA0 else 5
    if len(fields) <= spki_index:
        raise ValueError(f"Malformed X.509 TBSCertificate: expected SubjectPublicKeyInfo at index {spki_index}.")

    spki_tag, spki_raw = fields[spki_index]
    if spki_tag != 0x30:
        raise ValueError(f"Expected SubjectPublicKeyInfo SEQUENCE (0x30), got 0x{spki_tag:02x}.")
    return spki_raw


def cross_check_spki_with_openssl(
    cert_der: bytes, expected_spki_sha256: str, *, timeout_seconds: float = 15.0
) -> None:
    """When `openssl` is installed on PATH, cross-verify SPKI SHA-256 independently."""
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return
    p1 = subprocess.run(
        [openssl_bin, "x509", "-inform", "DER", "-pubkey", "-noout"],
        input=cert_der,
        capture_output=True,
        timeout=timeout_seconds,
        check=True,
    )
    p2 = subprocess.run(
        [openssl_bin, "pkey", "-pubin", "-outform", "DER"],
        input=p1.stdout,
        capture_output=True,
        timeout=timeout_seconds,
        check=True,
    )
    openssl_digest = hashlib.sha256(p2.stdout).hexdigest()
    if openssl_digest != expected_spki_sha256:
        raise RuntimeError(
            f"Cryptographic self-check failure: ASN.1 SPKI SHA-256 ({expected_spki_sha256}) "
            f"!= OpenSSL SPKI SHA-256 ({openssl_digest})."
        )


_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n]+?)\s*-----END CERTIFICATE-----"
)


def _parse_java_properties_file(props_path: Path) -> dict[str, str]:
    """Read a regular non-symlinked Java .properties file without logging or mutating secrets."""
    if props_path.is_symlink() or not props_path.is_file():
        raise RuntimeError(f"Properties file must be a regular non-symlinked file: {props_path}")
    parsed: dict[str, str] = {}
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
        escape_map = {"\\": "\\", ":": ":", "=": "=", "t": "\t", "n": "\n", "r": "\r", "f": "\f"}
        out_chars: list[str] = []
        i = 0
        while i < len(val_raw):
            if val_raw[i] == "\\" and i + 1 < len(val_raw):
                nxt = val_raw[i + 1]
                if nxt in escape_map:
                    out_chars.append(escape_map[nxt])
                    i += 2
                    continue
            out_chars.append(val_raw[i])
            i += 1
        parsed[key] = "".join(out_chars)
    return parsed


def extract_pkcs12_leaf_spki_sha256(
    keystore_path: Path,
    password: str,
    *,
    alias: str | None = None,
    keytool_bin: str | None = None,
    openssl_bin: str | None = None,
    timeout_seconds: float = 15.0,
) -> str:
    """Extract leaf X.509 certificate from a PKCS12 keystore (zero argv secret exposure) and return SPKI SHA-256 hex."""
    if keystore_path.is_symlink() or not keystore_path.is_file():
        raise RuntimeError(f"PKCS12 keystore must be a regular non-symlinked file: {keystore_path}")
    kt = keytool_bin or shutil.which("keytool")
    ossl = openssl_bin or shutil.which("openssl")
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
            m = _PEM_CERT_RE.search(proc.stdout or "")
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

    spki_der = extract_x509_spki_der(cert_der)
    spki_sha256_hex = hashlib.sha256(spki_der).hexdigest()
    cross_check_spki_with_openssl(cert_der, spki_sha256_hex, timeout_seconds=timeout_seconds)
    return spki_sha256_hex


def snapshot_daemon_spki_identity(
    *,
    config_file: Path | None = None,
    keystore_path: Path | None = None,
    keystore_password: str | None = None,
    signing_keystore_path: Path | None = None,
    keytool_bin: str | None = None,
    openssl_bin: str | None = None,
) -> dict[str, object]:
    """Snapshot frozen SPKI pins and keystore/config SHA-256 digests before/after daemon upgrade (zero secrets)."""
    config_sha256: str | None = None
    client_spki_sha256: str | None = None
    resolved_ks: Path | None = keystore_path
    resolved_pw: str | None = keystore_password
    resolved_alias: str | None = None
    resolved_signing_ks: Path | None = signing_keystore_path

    if config_file is not None:
        if config_file.is_symlink() or not config_file.is_file():
            raise RuntimeError(f"Config file must be a regular non-symlinked file: {config_file}")
        config_sha256 = _sha256_file_hex(config_file)
        props = _parse_java_properties_file(config_file)
        raw_alias = (props.get("SERVER_KEY_ALIAS") or props.get("serverKeyAlias") or "").strip()
        if raw_alias:
            resolved_alias = raw_alias
        raw_client_spki = (
            props.get("CLIENT_SPKI_SHA256_HEX")
            or props.get("pinnedClientSpkiSha256Hex")
            or ""
        ).strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", raw_client_spki):
            client_spki_sha256 = raw_client_spki
        if resolved_ks is None:
            raw_ks = (
                props.get("SERVER_KEYSTORE_PATH")
                or props.get("serverKeystorePath")
                or ""
            ).strip()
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
        if resolved_signing_ks is None:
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
        server_spki_sha256 = extract_pkcs12_leaf_spki_sha256(
            resolved_ks,
            resolved_pw,
            alias=resolved_alias,
            keytool_bin=keytool_bin,
            openssl_bin=openssl_bin,
        )
        keystore_sha256 = _sha256_file_hex(resolved_ks)
    elif config_file is None:
        raise RuntimeError(
            "Unable to snapshot server SPKI pin: either config_file or keystore_path+keystore_password is required."
        )

    signing_sha256: str | None = None
    if resolved_signing_ks is not None and resolved_signing_ks.is_file() and not resolved_signing_ks.is_symlink():
        signing_sha256 = _sha256_file_hex(resolved_signing_ks)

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
    """Assert frozen SPKI pins and identity keystores survived upgrade unchanged (constant-time comparison)."""
    before_srv_raw = before_snapshot.get("server_spki_sha256")
    after_srv_raw = after_snapshot.get("server_spki_sha256")
    if before_srv_raw is not None:
        before_srv = str(before_srv_raw).strip().lower()
        after_srv = str(after_srv_raw or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", before_srv) or not re.fullmatch(r"[0-9a-f]{64}", after_srv):
            return False, "invalid SPKI SHA-256 snapshot format"
        if not hmac.compare_digest(before_srv, after_srv):
            return False, f"server SPKI pin drifted: before={before_srv[:16]}... after={after_srv[:16]}..."
        if live_spki_sha256 is not None:
            norm_live = live_spki_sha256.strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", norm_live) or not hmac.compare_digest(before_srv, norm_live):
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


def parse_lock_bundle_text(raw_text: str) -> dict[str, object]:
    """Parse raw JSON or banner-wrapped `=== CHAOSTERMINAL LOCK BUNDLE ===` (plus legacy v3/v4 banners)."""
    stripped = raw_text.strip()
    m_banner = _BUNDLE_BANNER_RE.search(stripped)
    if m_banner is not None:
        json_block = m_banner.group(1).strip()
    elif BUNDLE_BEGIN_MARKER in stripped:
        after_begin = stripped.split(BUNDLE_BEGIN_MARKER, 1)[1]
        json_block = after_begin.split(BUNDLE_END_MARKER, 1)[0].strip()
    else:
        json_block = stripped
    data = json.loads(json_block)
    if not isinstance(data, dict):
        raise ValueError("Lock bundle root must be a JSON object.")
    return data


def validate_hex64(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value.strip()):
        raise ValueError(f"{field_name} must be an exact 64-character hexadecimal string.")
    return value.strip().lower()


def validate_hex64_csv(value: object, field_name: str) -> str:
    """Validate a single 64-hex hash or comma-separated allowlist of up to MAX_ALLOWLIST_HASHES unique hashes."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty 64-character hex string or comma-separated allowlist.")
    tokens = value.split(",", MAX_ALLOWLIST_HASHES)
    if not (1 <= len(tokens) <= MAX_ALLOWLIST_HASHES):
        raise ValueError(
            f"{field_name} must contain [1..{MAX_ALLOWLIST_HASHES}] hashes, got >={len(tokens)}."
        )
    deduped: list[str] = []
    seen: set[str] = set()
    for idx, raw_token in enumerate(tokens):
        trimmed = raw_token.strip()
        if not trimmed:
            raise ValueError(f"{field_name} contains an empty hash entry at index {idx}.")
        norm = validate_hex64(trimmed, f"{field_name}[{idx}]")
        if norm not in seen:
            seen.add(norm)
            deduped.append(norm)
    return ",".join(deduped)


def merge_allowed_hash_csv(existing_csv: str | None, additional_hashes: list[str], field_name: str) -> str:
    """Append additional validated 64-hex hashes onto an existing allowlist preserving order and deduplicating."""
    combined: list[str] = []
    seen: set[str] = set()
    if existing_csv is not None and existing_csv.strip():
        for h in validate_hex64_csv(existing_csv, field_name).split(","):
            if h not in seen:
                seen.add(h)
                combined.append(h)
    for idx, raw in enumerate(additional_hashes):
        h = validate_hex64(raw, f"{field_name}.add[{idx}]")
        if h not in seen:
            seen.add(h)
            combined.append(h)
    if not (1 <= len(combined) <= MAX_ALLOWLIST_HASHES):
        raise ValueError(
            f"{field_name} merged allowlist must contain [1..{MAX_ALLOWLIST_HASHES}] hashes, got {len(combined)}."
        )
    return ",".join(combined)


def validate_pbkdf2_iterations(value: object) -> int:
    if isinstance(value, bool):
        raise ValueError("PBKDF2_ITERATIONS must be an integer, not boolean.")
    try:
        iterations = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"PBKDF2_ITERATIONS must be an integer in [{PBKDF2_MIN_ITERATIONS}..{PBKDF2_MAX_ITERATIONS}].") from exc
    if not (PBKDF2_MIN_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS):
        raise ValueError(
            f"PBKDF2_ITERATIONS must be within [{PBKDF2_MIN_ITERATIONS}..{PBKDF2_MAX_ITERATIONS}], got {iterations}."
        )
    return iterations


def validate_phone_diagnostic_code(
    raw_code: str,
    flag_name: str = "--phone-diagnostic-code",
) -> str:
    """Validate the 4-4-4-4 uppercase hex enrollment diagnostic code from PhoneDeviceGuard."""
    if not isinstance(raw_code, str):
        raise ValueError("Diagnostic code must be a string in XXXX-XXXX-XXXX-XXXX uppercase hex format.")
    cleaned = raw_code.strip()
    if not _DIAGNOSTIC_CODE_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid {flag_name} {raw_code!r}: expected 4-4-4-4 uppercase hexadecimal format "
            "(e.g. A1B2-C3D4-E5F6-0123) from PhoneDeviceGuard's lock card."
        )
    return cleaned


def derive_diagnostic_code_device_hash(
    salt_hex: str,
    diagnostic_code: str,
    iterations: int = EXPECTED_PBKDF2_ITERATIONS,
    flag_name: str = "--phone-diagnostic-code",
) -> str:
    """
    Derive ALLOWED_PHONE_DEVICE_HASH from PhoneDeviceGuard's 4-4-4-4 uppercase hex diagnostic code
    via PBKDF2-HMAC-SHA256(bytes.fromhex(salt_hex), code.encode('utf-8'), iterations).
    """
    clean_salt = validate_hex64(salt_hex, "INSTALLATION_SALT_HEX")
    clean_code = validate_phone_diagnostic_code(diagnostic_code, flag_name=flag_name)
    checked_iters = validate_pbkdf2_iterations(iterations)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        clean_code.encode("utf-8"),
        bytes.fromhex(clean_salt),
        checked_iters,
        dklen=32,
    )
    return dk.hex()


def derive_diagnostic_code_device_hashes(
    salt_hex: str,
    diagnostic_codes: list[str],
    iterations: int = EXPECTED_PBKDF2_ITERATIONS,
    flag_name: str = "--phone-diagnostic-code",
) -> str:
    """Derive a validated comma-separated ALLOWED_PHONE_DEVICE_HASH allowlist from one or more diagnostic codes."""
    expanded: list[str] = []
    for raw_entry in diagnostic_codes:
        if not isinstance(raw_entry, str) or not raw_entry.strip():
            raise ValueError(f"Empty {flag_name} entry is forbidden.")
        for part in raw_entry.split(",", MAX_ALLOWLIST_HASHES):
            trimmed = part.strip()
            if not trimmed:
                raise ValueError(f"Empty comma-separated {flag_name} entry is forbidden.")
            expanded.append(trimmed)
            if len(expanded) > MAX_ALLOWLIST_HASHES:
                raise ValueError(
                    f"Expected [1..{MAX_ALLOWLIST_HASHES}] diagnostic codes for {flag_name}, got >{MAX_ALLOWLIST_HASHES}."
                )
    if not (1 <= len(expanded) <= MAX_ALLOWLIST_HASHES):
        raise ValueError(
            f"Expected [1..{MAX_ALLOWLIST_HASHES}] diagnostic codes for {flag_name}, got {len(expanded)}."
        )
    derived = [
        derive_diagnostic_code_device_hash(
            salt_hex=salt_hex,
            diagnostic_code=code,
            iterations=iterations,
            flag_name=flag_name,
        )
        for code in expanded
    ]
    return merge_allowed_hash_csv(None, derived, "ALLOWED_PHONE_DEVICE_HASH")


def parse_java_major_version(version_output: str) -> int:
    """Parse major version integer from `javac -version` / `java -version` output (handles 1.8 and 17/21/25+)."""
    lines: list[str] = []
    for raw_ln in (version_output or "").splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if re.match(r"^(?:NOTE:\s+)?Picked up\s+", ln, re.IGNORECASE):
            continue
        if re.match(r"^(?:(?:warning|error):|(?:openjdk|java)\b[^\"\r\n]*?\bvm\s+warning:)", ln, re.IGNORECASE):
            continue
        lines.append(ln)
    if not lines:
        raise ValueError(f"Could not parse JDK major version from: {version_output!r}")
    ver_tag = (
        r"(?:(?:ea|ga|rc|beta|alpha|internal|lts)(?:\.?\d+)?|b\d+|\d+[A-Za-z][A-Za-z0-9.-]*)"
    )
    ver = (
        r"(\d+)(?:\.(\d+)(?:\.\d+)*)?(?:_\d+)?"
        rf"(?:-{ver_tag}(?:\.\d+)*)?"
        r"(?:\+\d+(?:-[A-Za-z0-9.-]+)?)?"
    )
    m: re.Match[str] | None = None
    for pat in (
        rf"^javac\s+{ver}(?:\s|$)",
        rf'^(?:openjdk|java)(?:\s+version)?\s+"{ver}"(?:\s|$)',
        rf"^(?:openjdk|java)(?:\s+version)?\s+{ver}(?:\s|$)",
        rf"^{ver}$",
    ):
        for ln in lines:
            m = re.match(pat, ln, re.IGNORECASE)
            if m:
                break
        if m:
            break
    if not m:
        raise ValueError(f"Could not parse JDK major version from: {version_output!r}")
    major = int(m.group(1))
    if major == 1 and m.group(2):
        major = int(m.group(2))
    return major


def _resolve_jdk_tool_in_home(java_home: Path, tool_name: str) -> Path:
    suffix = ".exe" if platform.system().lower() == "windows" else ""
    candidate = java_home / "bin" / f"{tool_name}{suffix}"
    if candidate.is_file():
        return candidate
    if suffix:
        plain = java_home / "bin" / tool_name
        if plain.is_file():
            return plain
    raise RuntimeError(
        f"JAVA_HOME ({java_home}) is missing required JDK binary '{tool_name}'. "
        f"fix-next: Point JAVA_HOME to a full JDK 17 or JDK 21+ installation (not a JRE)."
    )


def _probe_jdk_major(tool_path: str) -> int:
    proc = subprocess.run([tool_path, "-version"], capture_output=True, text=True, check=False)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to query version from {tool_path}: {combined.strip() or f'exit {proc.returncode}'}"
        )
    return parse_java_major_version(combined)


def validate_jdk_preflight(*, require_javac: bool = True) -> dict[str, int]:
    """
    Validate JAVA_HOME and PATH `javac`/`java`/`keytool` compatibility up front against
    required `--release 17` / JDK 17/21+ toolchain with actionable `fix-next` diagnostics.
    """
    java_home_raw = os.environ.get("JAVA_HOME", "").strip()
    jh_javac_major: int | None = None
    jh_java_major: int | None = None

    if java_home_raw:
        java_home = Path(java_home_raw).expanduser()
        if not java_home.is_dir():
            raise RuntimeError(
                f"JAVA_HOME does not exist: {java_home_raw}. "
                "fix-next: Set JAVA_HOME to an installed JDK 17 or JDK 21+ directory."
            )
        jh_java = _resolve_jdk_tool_in_home(java_home, "java")
        _resolve_jdk_tool_in_home(java_home, "keytool")
        jh_java_major = _probe_jdk_major(str(jh_java))
        if jh_java_major < MIN_SUPPORTED_JDK_MAJOR:
            raise RuntimeError(
                f"JAVA_HOME ({java_home_raw}) uses unsupported JDK {jh_java_major}; "
                f"JDK {MIN_SUPPORTED_JDK_MAJOR}+ (JDK 17/21+) is required for --release 17 and d8/apksigner. "
                "fix-next: Install JDK 17 or JDK 21+ and update JAVA_HOME and PATH."
            )
        if require_javac:
            jh_javac = _resolve_jdk_tool_in_home(java_home, "javac")
            jh_javac_major = _probe_jdk_major(str(jh_javac))
            if jh_javac_major < MIN_SUPPORTED_JDK_MAJOR:
                raise RuntimeError(
                    f"JAVA_HOME javac ({jh_javac}) uses unsupported JDK {jh_javac_major}. "
                    "fix-next: Install JDK 17 or JDK 21+ and update JAVA_HOME and PATH."
                )

    java_bin = shutil.which("java")
    keytool_bin = shutil.which("keytool")
    javac_bin = shutil.which("javac") if require_javac else None

    if not java_bin or not keytool_bin or (require_javac and not javac_bin):
        missing = [
            name
            for name, found in (("javac", javac_bin if require_javac else "ok"), ("java", java_bin), ("keytool", keytool_bin))
            if not found
        ]
        raise RuntimeError(
            f"Missing required JDK tool(s) on PATH: {', '.join(missing)}. "
            "fix-next: Install JDK 17 or JDK 21+ and add $JAVA_HOME/bin to PATH (or pass --skip-build)."
        )

    path_java_major = _probe_jdk_major(java_bin)
    if path_java_major < MIN_SUPPORTED_JDK_MAJOR:
        raise RuntimeError(
            f"Active java ({java_bin}) is JDK {path_java_major}; JDK {MIN_SUPPORTED_JDK_MAJOR}+ (JDK 17/21+) is required. "
            "fix-next: Activate JDK 17 or JDK 21+ on PATH and JAVA_HOME."
        )

    result = {"java_major": path_java_major}
    if require_javac and javac_bin:
        path_javac_major = _probe_jdk_major(javac_bin)
        if path_javac_major < MIN_SUPPORTED_JDK_MAJOR:
            raise RuntimeError(
                f"Active javac ({javac_bin}) is JDK {path_javac_major}; JDK {MIN_SUPPORTED_JDK_MAJOR}+ is required for --release 17. "
                "fix-next: Activate JDK 17 or JDK 21+ on PATH and JAVA_HOME."
            )
        if path_javac_major != path_java_major:
            raise RuntimeError(
                f"PATH javac (JDK {path_javac_major}) mismatches PATH java (JDK {path_java_major}). "
                "fix-next: Ensure javac and java on PATH resolve to the same JDK 17/21+ installation."
            )
        if jh_javac_major is not None and jh_javac_major != path_javac_major:
            raise RuntimeError(
                f"JAVA_HOME (JDK {jh_javac_major}) mismatches active PATH javac (JDK {path_javac_major}). "
                "fix-next: Align PATH with JAVA_HOME (export PATH=\"$JAVA_HOME/bin:$PATH\")."
            )
        result["javac_major"] = path_javac_major
    elif jh_java_major is not None and jh_java_major != path_java_major:
        raise RuntimeError(
            f"JAVA_HOME (JDK {jh_java_major}) mismatches active PATH java (JDK {path_java_major}). "
            "fix-next: Align PATH with JAVA_HOME (export PATH=\"$JAVA_HOME/bin:$PATH\")."
        )

    return result


def _require_keytool_or_openssl() -> tuple[str | None, str | None]:
    java_home_raw = os.environ.get("JAVA_HOME", "").strip()
    keytool_bin = shutil.which("keytool")
    if not keytool_bin and java_home_raw:
        java_home = Path(java_home_raw).expanduser()
        candidate = java_home / "bin" / ("keytool.exe" if platform.system().lower() == "windows" else "keytool")
        if candidate.is_file():
            keytool_bin = str(candidate)
    openssl_bin = shutil.which("openssl")
    if not keytool_bin and not openssl_bin:
        raise RuntimeError(
            "Neither JDK `keytool` nor `openssl` was found on PATH (or JAVA_HOME/bin). "
            "fix-next: Install JDK 17/21+ (or OpenSSL) and set JAVA_HOME / PATH."
        )
    return keytool_bin, openssl_bin


def generate_ecdsa_p256_leaf_p12(
    *,
    output_p12: Path,
    alias: str,
    common_name: str,
    ext_key_usage: str,
    san_spec: str | None = None,
    validity_days: int = 825,
    legacy_android_pkcs12: bool = False,
) -> LeafKeystoreArtifact:
    """
    Generate an ephemeral-CA-free, self-signed leaf ECDSA P-256 (`secp256r1`) PKCS#12 keystore
    with `BasicConstraints:critical=ca:false` and a 256-bit CSPRNG password passed strictly via env,
    staged in a 0700 temp directory under `umask 077` and atomically replaced into `output_p12`.

    When `legacy_android_pkcs12=True`, forces classic PKCS#12 PBE algorithms so Android 10/11
    (API 29-30) BouncyCastle can unwrap the keystore without PBES2 (1.2.840.113549.1.5.13).
    """
    safe_cn = validate_x509_common_name(common_name)
    safe_alias = validate_x509_common_name(alias)
    if ext_key_usage not in ("serverAuth", "clientAuth"):
        raise ValueError(f"Unsupported ExtendedKeyUsage {ext_key_usage!r}; expected 'serverAuth' or 'clientAuth'.")
    if validity_days < 1 or validity_days > 9125:
        raise ValueError(f"Invalid certificate validity_days={validity_days}: expected 1..9125.")
    normalized_san, san_openssl = validate_and_normalize_san_spec(san_spec)

    keytool_bin, openssl_bin = _require_keytool_or_openssl()
    password = secrets.token_hex(32)

    with _private_umask(), tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        _apply_owner_only_chmod(tmp, 0o700)
        staged_p12 = tmp / "leaf.p12"

        if keytool_bin:
            env = {**os.environ, "CHAOSTERM_KT_PASS": password}
            cmd = [
                keytool_bin,
                "-genkeypair",
                "-keystore",
                str(staged_p12),
                "-storetype",
                "PKCS12",
                "-storepass:env",
                "CHAOSTERM_KT_PASS",
                "-keypass:env",
                "CHAOSTERM_KT_PASS",
                "-alias",
                safe_alias,
                "-keyalg",
                "EC",
                "-groupname",
                "secp256r1",
                "-sigalg",
                "SHA256withECDSA",
                "-validity",
                str(validity_days),
                "-dname",
                f"CN={safe_cn}, OU=QuantumMandate, O=Automatest",
                "-ext",
                "BasicConstraints:critical=ca:false",
                "-ext",
                "KeyUsage:critical=digitalSignature",
                "-ext",
                f"ExtendedKeyUsage={ext_key_usage}",
            ]
            if legacy_android_pkcs12:
                cmd.extend(
                    [
                        "-J-Dkeystore.pkcs12.certProtectionAlgorithm=PBEWithSHA1AndRC2_40",
                        "-J-Dkeystore.pkcs12.keyProtectionAlgorithm=PBEWithSHA1AndDESede",
                        "-J-Dkeystore.pkcs12.macAlgorithm=HmacPBESHA1",
                    ]
                )
            if normalized_san:
                cmd.extend(["-ext", f"SAN={normalized_san}"])

            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"keytool -genkeypair failed for {safe_alias}: {proc.stderr.strip() or proc.stdout.strip()}"
                )

            export_proc = subprocess.run(
                [
                    keytool_bin,
                    "-exportcert",
                    "-keystore",
                    str(staged_p12),
                    "-storetype",
                    "PKCS12",
                    "-storepass:env",
                    "CHAOSTERM_KT_PASS",
                    "-alias",
                    safe_alias,
                ],
                env=env,
                capture_output=True,
                check=False,
            )
            if export_proc.returncode != 0:
                raise RuntimeError(
                    f"keytool -exportcert failed for {safe_alias}: {export_proc.stderr.decode('utf-8', 'replace')}"
                )
            cert_der = export_proc.stdout
        else:
            assert openssl_bin is not None
            key_pem = tmp / "leaf.key.pem"
            cert_pem = tmp / "leaf.cert.pem"
            openssl_cnf = tmp / "leaf.cnf"
            write_private_text(
                openssl_cnf,
                "[req]\n"
                "distinguished_name = dn\n"
                "x509_extensions = v3_leaf\n"
                "prompt = no\n"
                "[dn]\n"
                f"CN = {safe_cn}\n"
                "OU = QuantumMandate\n"
                "O = Automatest\n"
                "[v3_leaf]\n"
                "basicConstraints = critical,CA:FALSE\n"
                "keyUsage = critical,digitalSignature\n"
                f"extendedKeyUsage = {ext_key_usage}\n"
                f"{san_openssl}",
            )
            subprocess.run(
                [openssl_bin, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_pem)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    openssl_bin,
                    "req",
                    "-new",
                    "-x509",
                    "-key",
                    str(key_pem),
                    "-sha256",
                    "-days",
                    str(validity_days),
                    "-config",
                    str(openssl_cnf),
                    "-extensions",
                    "v3_leaf",
                    "-out",
                    str(cert_pem),
                ],
                check=True,
                capture_output=True,
            )
            env = {**os.environ, "CHAOSTERM_OSSL_PASS": password}
            ossl_p12_cmd = [
                openssl_bin,
                "pkcs12",
                "-export",
                "-inkey",
                str(key_pem),
                "-in",
                str(cert_pem),
                "-name",
                safe_alias,
                "-passout",
                "env:CHAOSTERM_OSSL_PASS",
                "-out",
                str(staged_p12),
            ]
            if legacy_android_pkcs12:
                help_proc = subprocess.run(
                    [openssl_bin, "pkcs12", "-help"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if "-legacy" in (help_proc.stdout + help_proc.stderr):
                    ossl_p12_cmd.append("-legacy")
            subprocess.run(
                ossl_p12_cmd,
                env=env,
                check=True,
                capture_output=True,
            )
            der_proc = subprocess.run(
                [openssl_bin, "x509", "-in", str(cert_pem), "-outform", "DER"],
                check=True,
                capture_output=True,
            )
            cert_der = der_proc.stdout

        p12_bytes = staged_p12.read_bytes()

    spki_der = extract_x509_spki_der(cert_der)
    spki_sha256_hex = hashlib.sha256(spki_der).hexdigest()
    cross_check_spki_with_openssl(cert_der, spki_sha256_hex)
    cert_sha256_colon = format_colon_fingerprint(hashlib.sha256(cert_der).digest())

    write_private_bytes(output_p12, p12_bytes)

    return LeafKeystoreArtifact(
        keystore_path=output_p12,
        keystore_password=password,
        alias=safe_alias,
        cert_der=cert_der,
        spki_der=spki_der,
        spki_sha256_hex=spki_sha256_hex,
        cert_sha256_colon=cert_sha256_colon,
    )


def _export_apk_cert_der(
    *,
    keystore_path: Path,
    password: str,
    alias: str,
    keytool_bin: str | None,
    openssl_bin: str | None,
) -> bytes:
    if keytool_bin:
        env = {**os.environ, "CHAOSTERM_APK_PASS": password}
        export_proc = subprocess.run(
            [
                keytool_bin,
                "-exportcert",
                "-keystore",
                str(keystore_path),
                "-storetype",
                "PKCS12",
                "-storepass:env",
                "CHAOSTERM_APK_PASS",
                "-alias",
                alias,
            ],
            env=env,
            capture_output=True,
            check=True,
        )
        return export_proc.stdout

    assert openssl_bin is not None
    env = {**os.environ, "CHAOSTERM_APK_PASS": password}
    pem_proc = subprocess.run(
        [
            openssl_bin,
            "pkcs12",
            "-in",
            str(keystore_path),
            "-passin",
            "env:CHAOSTERM_APK_PASS",
            "-nokeys",
            "-clcerts",
        ],
        env=env,
        capture_output=True,
        check=True,
    )
    der_proc = subprocess.run(
        [openssl_bin, "x509", "-outform", "DER"],
        input=pem_proc.stdout,
        capture_output=True,
        check=True,
    )
    return der_proc.stdout


_SHA1_COLON_RE = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){19}$")
_KEYTOOL_SHA1_RE = re.compile(
    r"^\s*SHA1:\s*([0-9A-F]{2}(?::[0-9A-F]{2}){19})\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_OPENSSL_SHA1_RE = re.compile(
    r"^\s*(?:SHA1|SHA-1)\s+Fingerprint\s*=\s*([0-9A-F]{2}(?::[0-9A-F]{2}){19})\s*$",
    re.IGNORECASE | re.MULTILINE,
)


def _extract_cert_sha1_colon(
    cert_der: bytes,
    *,
    keytool_bin: str | None,
    openssl_bin: str | None,
) -> str:
    """
    Extract the public X.509 DER certificate SHA-1 display fingerprint (``AA:BB:...``)
    required by Android OIDC Native OAuth Client ID registration via ``openssl`` or ``keytool``.
    Zero secret or password hashing is performed here.
    """
    if not cert_der:
        raise RuntimeError("Empty X.509 DER certificate bytes; cannot extract SHA-1 fingerprint.")

    openssl_err: str | None = None
    if openssl_bin:
        try:
            proc = subprocess.run(
                [openssl_bin, "x509", "-inform", "DER", "-noout", "-fingerprint", "-sha1"],
                input=cert_der,
                capture_output=True,
                timeout=15.0,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            openssl_err = f"Failed to run openssl for X.509 SHA-1 fingerprint: {exc}"
        else:
            if proc.returncode == 0:
                out_text = proc.stdout.decode("utf-8", errors="replace")
                m = _OPENSSL_SHA1_RE.search(out_text)
                if m and _SHA1_COLON_RE.fullmatch(m.group(1).upper()):
                    return m.group(1).upper()
                openssl_err = f"Unexpected openssl SHA-1 fingerprint output: {out_text.strip()!r}"
            else:
                err = proc.stderr.decode("utf-8", errors="replace").strip()
                openssl_err = f"Failed to extract X.509 SHA-1 fingerprint via openssl: {err}"
        if not keytool_bin:
            raise RuntimeError(openssl_err)

    if keytool_bin:
        with _private_umask(), tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            _apply_owner_only_chmod(tmp, 0o700)
            der_path = tmp / "apk-signer.der"
            write_private_bytes(der_path, cert_der)
            try:
                proc = subprocess.run(
                    [
                        keytool_bin,
                        "-J-Duser.language=en",
                        "-J-Duser.country=US",
                        "-printcert",
                        "-file",
                        str(der_path),
                    ],
                    capture_output=True,
                    timeout=15.0,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                ctx = f" (after openssl error: {openssl_err})" if openssl_err else ""
                raise RuntimeError(
                    f"Failed to run keytool for X.509 SHA-1 fingerprint: {exc}{ctx}"
                ) from exc
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            ctx = f" (after openssl error: {openssl_err})" if openssl_err else ""
            raise RuntimeError(f"Failed to extract X.509 SHA-1 fingerprint via keytool: {err}{ctx}")
        out_text = proc.stdout.decode("utf-8", errors="replace")
        m = _KEYTOOL_SHA1_RE.search(out_text)
        if not m:
            ctx = f" (after openssl error: {openssl_err})" if openssl_err else ""
            raise RuntimeError(
                f"Could not parse SHA1 fingerprint from keytool -printcert output{ctx}."
            )
        fp = m.group(1).upper()
        if not _SHA1_COLON_RE.fullmatch(fp):
            raise RuntimeError(f"Malformed keytool SHA-1 fingerprint: {fp!r}")
        return fp

    raise RuntimeError(
        openssl_err or "Neither openssl nor keytool is available to extract X.509 SHA-1 fingerprint."
    )


def ensure_apk_release_keystore(
    secrets_dir: Path,
    rotate: bool = False,
) -> ApkSigningIdentity:
    """
    Create or load a persistent Android APK release signing PKCS#12 keystore (RSA-4096, 25-year validity)
    and extract its exact SHA-1 and SHA-256 certificate fingerprints for OIDC OAuth Client ID binding.

    Safety guarantees:
      - NEVER unlinks an existing `android-release-signing.p12` when `android-release-signing.json`
        is missing or corrupt; fails closed with recovery instructions unless `rotate=True`.
      - On `rotate=True`, stages and verifies the new keystore BEFORE backing up the existing `.p12`
        (and `.json` if present) to `0600` `.bak` files and atomically replacing into place.
    """
    ensure_private_dir(secrets_dir)
    keytool_bin, openssl_bin = _require_keytool_or_openssl()
    keystore_path = secrets_dir / "android-release-signing.p12"
    meta_path = secrets_dir / "android-release-signing.json"
    created_new = False

    if not rotate and (keystore_path.exists() or keystore_path.is_symlink()):
        _validate_regular_non_symlink(keystore_path, "APK release keystore")
        if meta_path.is_symlink():
            raise RuntimeError(f"Refusing symbolic link for APK release signing metadata: {meta_path}")
        if not meta_path.is_file():
            raise RuntimeError(
                f"Persistent APK release keystore {keystore_path} exists, but metadata file {meta_path} is missing! "
                "Refusing to overwrite your 25-year APK signing identity. Restore android-release-signing.json from backup "
                "or pass --rotate-apk-keystore explicitly if you intend to mint a new signing identity and update OIDC OAuth SHA-1."
            )
        if os.name != "nt" and platform.system().lower() != "windows":
            for sec_path in (keystore_path, meta_path):
                mode = sec_path.stat().st_mode & 0o777
                if mode & 0o077:
                    raise RuntimeError(
                        f"Insecure permissions {oct(mode)} on {sec_path.name}; "
                        f"fix-next: run chmod 600 on {sec_path.name}"
                    )
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            password = str(meta["keystore_password"])
            if not password:
                raise KeyError("empty keystore_password")
        except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise RuntimeError(
                f"Persistent APK release keystore {keystore_path} exists, but {meta_path} could not be parsed ({exc}). "
                "Refusing to overwrite android-release-signing.p12; repair android-release-signing.json or pass --rotate-apk-keystore."
            ) from exc
        cert_der = _export_apk_cert_der(
            keystore_path=keystore_path,
            password=password,
            alias=APK_SIGNING_ALIAS,
            keytool_bin=keytool_bin,
            openssl_bin=openssl_bin,
        )
    elif not rotate and not keystore_path.exists() and meta_path.exists():
        # Stale metadata without keystore -> mint fresh keystore cleanly.
        rotate = True

    if rotate or not keystore_path.exists():
        password = secrets.token_hex(32)
        with _private_umask(), tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            _apply_owner_only_chmod(tmp, 0o700)
            staged_ks = tmp / "android-release-signing.p12"

            if keytool_bin:
                env = {**os.environ, "CHAOSTERM_APK_PASS": password}
                proc = subprocess.run(
                    [
                        keytool_bin,
                        "-genkeypair",
                        "-keystore",
                        str(staged_ks),
                        "-storetype",
                        "PKCS12",
                        "-storepass:env",
                        "CHAOSTERM_APK_PASS",
                        "-keypass:env",
                        "CHAOSTERM_APK_PASS",
                        "-alias",
                        APK_SIGNING_ALIAS,
                        "-keyalg",
                        "RSA",
                        "-keysize",
                        "4096",
                        "-sigalg",
                        "SHA256withRSA",
                        "-validity",
                        "9125",
                        "-dname",
                        "CN=ChaosTerminal Release Signer, OU=MobileSecurity, O=Automatest",
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    raise RuntimeError(f"Failed to generate APK release keystore: {proc.stderr.strip()}")
            else:
                assert openssl_bin is not None
                key_pem = tmp / "apk.key.pem"
                cert_pem = tmp / "apk.cert.pem"
                subprocess.run(
                    [
                        openssl_bin,
                        "req",
                        "-x509",
                        "-newkey",
                        "rsa:4096",
                        "-nodes",
                        "-keyout",
                        str(key_pem),
                        "-out",
                        str(cert_pem),
                        "-sha256",
                        "-days",
                        "9125",
                        "-subj",
                        "/O=Automatest/OU=MobileSecurity/CN=ChaosTerminal Release Signer",
                    ],
                    check=True,
                    capture_output=True,
                )
                env = {**os.environ, "CHAOSTERM_APK_PASS": password}
                subprocess.run(
                    [
                        openssl_bin,
                        "pkcs12",
                        "-export",
                        "-inkey",
                        str(key_pem),
                        "-in",
                        str(cert_pem),
                        "-name",
                        APK_SIGNING_ALIAS,
                        "-passout",
                        "env:CHAOSTERM_APK_PASS",
                        "-out",
                        str(staged_ks),
                    ],
                    env=env,
                    check=True,
                    capture_output=True,
                )

            cert_der = _export_apk_cert_der(
                keystore_path=staged_ks,
                password=password,
                alias=APK_SIGNING_ALIAS,
                keytool_bin=keytool_bin,
                openssl_bin=openssl_bin,
            )
            new_ks_bytes = staged_ks.read_bytes()

        # Only after new keystore generation + cert verification succeed, back up old identity if rotating.
        if keystore_path.is_file():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            write_private_bytes(secrets_dir / f"android-release-signing.p12.{stamp}.bak", keystore_path.read_bytes())
            write_private_bytes(secrets_dir / "android-release-signing.p12.bak", keystore_path.read_bytes())
            if meta_path.is_file():
                write_private_bytes(secrets_dir / f"android-release-signing.json.{stamp}.bak", meta_path.read_bytes())
                write_private_bytes(secrets_dir / "android-release-signing.json.bak", meta_path.read_bytes())

        write_private_bytes(keystore_path, new_ks_bytes)
        write_private_text(
            meta_path,
            json.dumps(
                {
                    "keystore_file": keystore_path.name,
                    "alias": APK_SIGNING_ALIAS,
                    "keystore_password": password,
                    "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                },
                indent=2,
            )
            + "\n",
        )
        created_new = True

    sha1_colon = _extract_cert_sha1_colon(
        cert_der,
        keytool_bin=keytool_bin,
        openssl_bin=openssl_bin,
    )
    sha256_colon = format_colon_fingerprint(hashlib.sha256(cert_der).digest())

    return ApkSigningIdentity(
        keystore_path=keystore_path,
        keystore_password=password,
        alias=APK_SIGNING_ALIAS,
        sha1_colon=sha1_colon,
        sha256_colon=sha256_colon,
        created_new=created_new,
    )


def format_java_properties(header_comment: str, entries: dict[str, str | int]) -> str:
    """
    Serialize deterministic Java `.properties` content escaping backslashes, control chars,
    and leading whitespace so `java.util.Properties.load()` round-trips 100% losslessly.
    """
    safe_header = header_comment.replace("\r", " ").replace("\n", " ")
    lines = [
        f"# {safe_header}",
        f"# Sealed at UTC: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "# DO NOT COMMIT THIS FILE TO PUBLIC GIT REPOSITORIES.",
        "",
    ]
    for key, raw_val in entries.items():
        if not _PROP_KEY_RE.fullmatch(key):
            raise ValueError(f"Invalid Java .properties key {key!r}.")
        val = (
            str(raw_val)
            .replace("\\", "\\\\")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t")
            .replace("\f", "\\f")
        )
        if val.startswith(" "):
            val = "\\" + val
        lines.append(f"{key}={val}")
    return "\n".join(lines) + "\n"


def resolve_default_android_assets_dir(project_root: Path) -> Path:
    """Detect `android-app/app/src/main/assets` vs `android-app/src/main/assets`."""
    nested = project_root / "android-app" / "app" / "src" / "main"
    if nested.is_dir() or (project_root / "android-app" / "app" / "build.gradle.kts").is_file():
        return nested / "assets"
    return project_root / "android-app" / "src" / "main" / "assets"


def resolve_default_external_config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg) / "chaos-terminal"
    if platform.system().lower() == "windows" or os.name == "nt":
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata:
            return Path(appdata) / "chaos-terminal"
    return Path.home() / ".config" / "chaos-terminal"


def resolve_default_secrets_dir() -> Path:
    """
    Canonical user-scoped secrets directory across Linux/macOS/Windows:
    `$XDG_CONFIG_HOME/chaos-terminal/.chaosterm-secrets`, `%APPDATA%/chaos-terminal/.chaosterm-secrets`,
    or `~/.config/chaos-terminal/.chaosterm-secrets`.
    """
    return resolve_default_external_config_dir() / ".chaosterm-secrets"


def migrate_legacy_repo_secrets_dir(project_root: Path, target_dir: Path) -> list[str]:
    """
    Detect a legacy in-repo `<project-root>/.chaosterm-secrets/` directory and migrate missing files
    atomically (`0600`) to `target_dir`, emitting warnings on divergence or legacy presence.
    """
    legacy_dir = project_root / ".chaosterm-secrets"
    if legacy_dir.is_symlink():
        raise RuntimeError("Refusing symlinked legacy .chaosterm-secrets directory.")
    if not legacy_dir.is_dir():
        return []
    try:
        if legacy_dir.resolve() == target_dir.resolve():
            return []
    except OSError:
        pass

    ensure_private_dir(target_dir)
    migrated: list[str] = []
    print(
        "[provision-and-lock] WARNING: Legacy in-repo .chaosterm-secrets/ detected; "
        "migrating to canonical user-scoped config directory.",
        file=sys.stderr,
    )
    for entry in sorted(legacy_dir.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or not entry.is_file():
            continue
        dst = target_dir / entry.name
        if dst.is_symlink():
            raise RuntimeError(f"Refusing to overwrite symlinked file: {entry.name}")
        src_bytes = entry.read_bytes()
        if not dst.exists():
            write_private_bytes(dst, src_bytes)
            migrated.append(entry.name)
            print(
                f"[provision-and-lock] Migrated {entry.name} to user-scoped .chaosterm-secrets/ (0600).",
                file=sys.stderr,
            )
        elif entry.name == "android-release-signing.p12" and dst.read_bytes() != src_bytes:
            print(
                "[provision-and-lock] WARNING: Legacy in-repo android-release-signing.p12 differs from canonical "
                "user-scoped keystore; keeping canonical release keystore and ignoring legacy in-repo file.",
                file=sys.stderr,
            )
    if migrated:
        print(
            "[provision-and-lock] After verifying your Drive backup, securely remove legacy in-repo .chaosterm-secrets/.",
            file=sys.stderr,
        )
    return migrated


def _validate_regular_non_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise RuntimeError(f"Refusing symbolic link for {label}: {path}")
    if not path.is_file():
        raise RuntimeError(f"Missing required {label}: {path}")


def _sha256_file_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_apk_keystore_backup(
    *,
    secrets_dir: Path,
    apk_signing: ApkSigningIdentity,
    project_root: Path | None = None,
    backup_dir: Path | None = None,
    confirm_backup: bool = False,
    backup_location: str = "",
    allow_interactive_prompt: bool = False,
) -> Path:
    """
    Enforce external/Drive backup verification before minting/signing release APKs.
    Verifies SHA-256 parity of `android-release-signing.p12` + `android-release-signing.json`
    and certificate SHA-1/SHA-256 fingerprints against `android-release-signing.backup.json`
    and/or an external `--backup-dir`.
    """
    vault_dir = secrets_dir
    ks_path = vault_dir / "android-release-signing.p12"
    meta_path = vault_dir / "android-release-signing.json"
    receipt_path = vault_dir / APK_BACKUP_RECEIPT_FILENAME

    _validate_regular_non_symlink(ks_path, "APK release keystore")
    _validate_regular_non_symlink(meta_path, "APK release signing metadata")
    if receipt_path.is_symlink():
        raise RuntimeError(f"Refusing symlinked backup verification receipt: {receipt_path}")

    ks_sha256 = _sha256_file_hex(ks_path)
    meta_sha256 = _sha256_file_hex(meta_path)
    cert_sha1 = str(apk_signing.sha1_colon)
    cert_sha256 = str(apk_signing.sha256_colon)
    target_label = backup_location.strip()

    if backup_dir is not None:
        resolved_backup_dir = backup_dir.expanduser().resolve()
        if backup_dir.is_symlink():
            raise RuntimeError(f"Refusing symlinked --backup-dir: {backup_dir}")
        if project_root is not None:
            try:
                resolved_backup_dir.relative_to(project_root.resolve())
                print(
                    "[provision-and-lock] WARNING: --backup-dir is inside the git repository; "
                    "prefer an external/Drive directory outside the repo.",
                    file=sys.stderr,
                )
            except ValueError:
                pass
        ensure_private_dir(resolved_backup_dir)
        dst_ks = resolved_backup_dir / "android-release-signing.p12"
        dst_meta = resolved_backup_dir / "android-release-signing.json"
        for dst_file in (dst_ks, dst_meta):
            if dst_file.is_symlink():
                raise RuntimeError(f"Refusing symlinked file in --backup-dir: {dst_file}")

        if dst_ks.exists() and _sha256_file_hex(dst_ks) != ks_sha256 and not confirm_backup:
            raise RuntimeError(
                f"Existing backup keystore {dst_ks} has a different SHA-256 than local {ks_path}! "
                "Refusing to overwrite your external backup silently. Pass --confirm-keystore-backup if you intentionally rotated keys."
            )
        if not dst_ks.exists() or _sha256_file_hex(dst_ks) != ks_sha256:
            write_private_bytes(dst_ks, ks_path.read_bytes())
        if not dst_meta.exists() or _sha256_file_hex(dst_meta) != meta_sha256:
            write_private_bytes(dst_meta, meta_path.read_bytes())

        if _sha256_file_hex(dst_ks) != ks_sha256 or _sha256_file_hex(dst_meta) != meta_sha256:
            raise RuntimeError(f"Backup parity check failed in {resolved_backup_dir}: SHA-256 mismatch after sync.")
        if not target_label:
            target_label = str(resolved_backup_dir)
        confirm_backup = True

    receipt_valid = False
    if receipt_path.is_file():
        try:
            existing = json.loads(receipt_path.read_text(encoding="utf-8"))
            receipt_valid = (
                existing.get("keystore_sha256") == ks_sha256
                and existing.get("meta_sha256") == meta_sha256
                and existing.get("cert_sha1_colon") == cert_sha1
                and existing.get("cert_sha256_colon") == cert_sha256
            )
        except (OSError, json.JSONDecodeError, TypeError):
            receipt_valid = False

    if receipt_valid and backup_dir is None:
        return receipt_path

    if not confirm_backup and allow_interactive_prompt and sys.stdin.isatty():
        print(
            "\n[provision-and-lock] KEYSTORE DISASTER-RECOVERY CHECK:\n"
            "  Back up BOTH android-release-signing.p12 and android-release-signing.json\n"
            "  from your user-scoped .chaosterm-secrets/ directory to Cloud Drive / external storage.\n"
            "  Type YES to confirm external backup is complete: ",
            end="",
            file=sys.stderr,
            flush=True,
        )
        answer = sys.stdin.readline().strip()
        if answer == "YES":
            confirm_backup = True

    if not confirm_backup:
        raise RuntimeError(
            "APK release keystore backup is unverified or stale for the current signing key.\n"
            "fix-next: Back up BOTH android-release-signing.p12 and android-release-signing.json to Cloud Drive / external storage, "
            "then re-run with --backup-dir <DRIVE_SYNC_DIR> (or --confirm-keystore-backup after manual upload)."
        )

    receipt_payload = {
        "schema_version": "1.0",
        "keystore_file": ks_path.name,
        "meta_file": meta_path.name,
        "keystore_sha256": ks_sha256,
        "meta_sha256": meta_sha256,
        "cert_sha1_colon": cert_sha1,
        "cert_sha256_colon": cert_sha256,
        "backup_target": target_label or "owner-confirmed-external-backup",
        "verified_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    write_private_text(receipt_path, json.dumps(receipt_payload, indent=2) + "\n")
    return receipt_path


def run_locked_gradle_build(
    *,
    project_root: Path,
    apk_signing: ApkSigningIdentity,
    gradle_tasks: list[str] | None = None,
    skip_tests: bool = False,
) -> None:
    """
    Build the locked `protocol-core` + `chaos-server` fat `.jar` via Maven (running unit & security
    proof suites by default unless `skip_tests=True`) and sign the API 35 `.apk` via `build-apk.sh`,
    passing APK release signing secrets strictly via environment variables (`CWE-214`).
    """
    _ = gradle_tasks  # retained for backward-compatible caller signature
    validate_jdk_preflight(require_javac=True)
    mvn_bin = shutil.which("mvn")
    apk_script = project_root / "android-app" / "build-apk.sh"
    if not mvn_bin or not (project_root / "pom.xml").is_file() or not apk_script.is_file():
        raise RuntimeError(
            f"Expected Maven (`mvn`), {project_root / 'pom.xml'}, and {apk_script} for locked build. "
            "Install Maven 3.8+ / JDK 17+ or pass --skip-build."
        )

    env = {
        **os.environ,
        "CHAOSTERM_RELEASE_STORE_FILE": str(apk_signing.keystore_path.resolve()),
        "CHAOSTERM_RELEASE_STORE_PASSWORD": apk_signing.keystore_password,
        "CHAOSTERM_RELEASE_KEY_ALIAS": apk_signing.alias,
        "CHAOSTERM_RELEASE_KEY_PASSWORD": apk_signing.keystore_password,
    }
    mvn_cmd = [mvn_bin, "-B", "-ntp", "package"]
    if skip_tests:
        mvn_cmd.append("-DskipTests")
    print("[provision-and-lock] Building & verifying locked protocol-core + chaos-server fat .jar via Maven...")
    subprocess.run(mvn_cmd, cwd=str(project_root), env=env, check=True)
    print("[provision-and-lock] Building & signing locked Android API 35 .apk via build-apk.sh...")
    subprocess.run(["bash", str(apk_script)], cwd=str(project_root / "android-app"), env=env, check=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Generate 1-to-1 paired ECDSA P-256 mTLS PKCS#12 keystores, extract leaf SPKI SHA-256 pins, "
            "seal chaosterm-lock.properties for chaos-server and android-app (or ~/.config/chaos-terminal "
            "with --config-only), print APK OAuth SHA-1/SHA-256 fingerprints, and build the locked .jar + signed .apk."
        )
    )
    parser.add_argument(
        "--bundle",
        default="-",
        help="Path to the Lock Bundle JSON file produced by chaos_phone_fingerprint.py, or '-' for stdin.",
    )
    parser.add_argument(
        "--project-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Root directory of chaos-terminal repository.",
    )
    parser.add_argument(
        "--secrets-dir",
        type=Path,
        help=(
            "Directory for local private keystores & APK signing metadata "
            "(default: $XDG_CONFIG_HOME/chaos-terminal/.chaosterm-secrets, "
            "~/.config/chaos-terminal/.chaosterm-secrets, or %%APPDATA%%/chaos-terminal/.chaosterm-secrets)."
        ),
    )
    parser.add_argument("--server-resources-dir", type=Path, help="Override chaos-server resources directory.")
    parser.add_argument("--android-assets-dir", type=Path, help="Override android-app assets directory.")
    parser.add_argument(
        "--backup-dir",
        type=Path,
        help=(
            "External/Drive backup directory for android-release-signing.p12 + .json; "
            "verifies SHA-256 parity and records android-release-signing.backup.json."
        ),
    )
    parser.add_argument(
        "--confirm-keystore-backup",
        action="store_true",
        help="Explicitly confirm external/Drive backup of android-release-signing.p12 + .json before release APK signing.",
    )
    parser.add_argument(
        "--backup-location",
        default="",
        help="Optional label for external backup location recorded in android-release-signing.backup.json.",
    )
    parser.add_argument(
        "--verify-keystore-backup",
        action="store_true",
        help="Verify/record external backup readiness for the existing canonical release keystore without requiring --bundle.",
    )
    parser.add_argument(
        "--config-only",
        action="store_true",
        help=(
            "Write external 0600 server mTLS keystore & chaosterm-lock.properties into ~/.config/chaos-terminal/ "
            "(or --config-dir) with SERVER_KEYSTORE_PATH without mutating repository resource directories."
        ),
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        help="Override external 0700 config directory for --config-only (default: $XDG_CONFIG_HOME/chaos-terminal or ~/.config/chaos-terminal).",
    )
    parser.add_argument("--host-ip", help="Override CHAOS_LAN_IP from bundle.")
    parser.add_argument(
        "--internet-endpoint",
        help="Optional default Internet WSS tunnel URL (wss://...) or WAN/Tailscale host.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_SERVER_PORT,
        help=f"mTLS TCP port (default: {DEFAULT_SERVER_PORT}).",
    )
    parser.add_argument("--oauth-client-id", help="Override OIDC_CLIENT_ID (<id>.apps.<provider-domain>).")
    parser.add_argument(
        "--package-name",
        default=DEFAULT_PACKAGE_NAME,
        help=f"Android package name (default: {DEFAULT_PACKAGE_NAME}).",
    )
    parser.add_argument(
        "--phone-diagnostic-code",
        action="append",
        metavar="XXXX-XXXX-XXXX-XXXX",
        help=(
            "Override ALLOWED_PHONE_DEVICE_HASH by deriving PBKDF2-HMAC-SHA256 from PhoneDeviceGuard's "
            "4-4-4-4 uppercase hex lock-card diagnostic code. Repeat or pass comma-separated codes to "
            "enroll multiple owner phones concurrently."
        ),
    )
    parser.add_argument(
        "--append-phone-diagnostic-code",
        action="append",
        metavar="XXXX-XXXX-XXXX-XXXX",
        help=(
            "Append one or more additional 4-4-4-4 uppercase hex diagnostic codes onto the input "
            "bundle's ALLOWED_PHONE_DEVICE_HASH (or --phone-diagnostic-code) allowlist."
        ),
    )
    parser.add_argument(
        "--rotate-apk-keystore",
        action="store_true",
        help=(
            "Force regeneration of the persistent Android APK release signing keystore (backs up existing "
            ".p12 to .bak). WARNING: Rotating the APK release signing key changes Android 8+ "
            "Settings.Secure.ANDROID_ID (SSAID) and requires re-sealing ALLOWED_PHONE_DEVICE_HASH "
            "(e.g. via --phone-diagnostic-code)."
        ),
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Provision keystores and sealed chaosterm-lock.properties without invoking Maven / build-apk.sh.",
    )
    parser.add_argument(
        "--skip-tests",
        action="store_true",
        help="Skip Maven TestNG execution during the locked daemon JAR build (tests run by default).",
    )
    parser.add_argument(
        "--gradle-tasks",
        nargs="+",
        default=[":protocol-core:test", ":chaos-server:build", ":android-app:assembleRelease"],
        help=argparse.SUPPRESS,
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    with _private_umask():
        try:
            project_root = args.project_root.resolve()
            if args.verify_keystore_backup:
                if args.secrets_dir is not None:
                    secrets_dir = ensure_private_dir(args.secrets_dir.resolve())
                elif args.config_dir is not None:
                    secrets_dir = ensure_private_dir((args.config_dir.resolve() / ".chaosterm-secrets"))
                else:
                    secrets_dir = ensure_private_dir(resolve_default_secrets_dir().resolve())
                    migrate_legacy_repo_secrets_dir(project_root, secrets_dir)
                apk_signing = ensure_apk_release_keystore(secrets_dir=secrets_dir, rotate=False)
                verify_apk_keystore_backup(
                    secrets_dir=secrets_dir,
                    apk_signing=apk_signing,
                    project_root=project_root,
                    backup_dir=args.backup_dir,
                    confirm_backup=args.confirm_keystore_backup,
                    backup_location=args.backup_location,
                    allow_interactive_prompt=True,
                )
                print(
                    "[provision-and-lock] Backup verified: android-release-signing.backup.json written (0600)."
                )
                return 0

            if args.bundle == "-":
                if sys.stdin.isatty():
                    print(
                        "[provision-and-lock] Paste the `=== CHAOSTERMINAL LOCK BUNDLE ===` block and press Ctrl-D (Ctrl-Z on Windows):",
                        file=sys.stderr,
                    )
                raw_bundle_text = sys.stdin.read()
            else:
                raw_bundle_text = Path(args.bundle).read_text(encoding="utf-8")

            bundle = parse_lock_bundle_text(raw_bundle_text)

            salt_hex = validate_hex64(bundle.get("INSTALLATION_SALT_HEX"), "INSTALLATION_SALT_HEX")
            host_hw_hash = validate_hex64(bundle.get("CHAOS_HARDWARE_LOCK_HASH"), "CHAOS_HARDWARE_LOCK_HASH")
            phone_mac_hash = validate_hex64_csv(bundle.get("ALLOWED_PHONE_MAC_HASH"), "ALLOWED_PHONE_MAC_HASH")
            oidc_id_hash = validate_hex64(bundle.get("ALLOWED_OIDC_IDENTITY_HASH"), "ALLOWED_OIDC_IDENTITY_HASH")

            iterations = validate_pbkdf2_iterations(bundle.get("PBKDF2_ITERATIONS", EXPECTED_PBKDF2_ITERATIONS))
            if args.phone_diagnostic_code:
                phone_dev_hash = derive_diagnostic_code_device_hashes(
                    salt_hex=salt_hex,
                    diagnostic_codes=args.phone_diagnostic_code,
                    iterations=iterations,
                )
            else:
                phone_dev_hash = validate_hex64_csv(
                    bundle.get("ALLOWED_PHONE_DEVICE_HASH"), "ALLOWED_PHONE_DEVICE_HASH"
                )
            if args.append_phone_diagnostic_code:
                extra_csv = derive_diagnostic_code_device_hashes(
                    salt_hex=salt_hex,
                    diagnostic_codes=args.append_phone_diagnostic_code,
                    iterations=iterations,
                    flag_name="--append-phone-diagnostic-code",
                )
                phone_dev_hash = merge_allowed_hash_csv(
                    phone_dev_hash, extra_csv.split(","), "ALLOWED_PHONE_DEVICE_HASH"
                )

            host_ip = str(ipaddress.IPv4Address((args.host_ip or str(bundle.get("CHAOS_LAN_IP", ""))).strip()))
            if not (1 <= args.port <= 65535):
                raise ValueError(f"Invalid --port {args.port}: expected 1..65535.")

            model_label = str(bundle.get("CHAOS_MODEL_LABEL", "Workstation")).strip() or "Workstation"
            host_nic_iface = str(bundle.get("CHAOS_NIC_INTERFACE", "")).strip()
            internet_endpoint = (
                args.internet_endpoint
                if args.internet_endpoint is not None
                else str(bundle.get("CHAOS_INTERNET_ENDPOINT", ""))
            ).strip()
            oauth_client_id = (
                args.oauth_client_id
                if args.oauth_client_id is not None
                else str(bundle.get("OIDC_CLIENT_ID", ""))
            ).strip()
            if oauth_client_id:
                if " " in oauth_client_id or "/" in oauth_client_id:
                    raise ValueError("--oauth-client-id must be a valid OIDC client ID.")
                oauth_labels = oauth_client_id.split(".")
                if not oauth_labels or not all(oauth_labels):
                    raise ValueError("--oauth-client-id must not contain empty dot-separated labels.")
                for lbl in oauth_labels:
                    if not re.fullmatch(r"[A-Za-z0-9_-]+", lbl):
                        raise ValueError(f"Invalid characters in --oauth-client-id label: {lbl!r}.")
                if len(oauth_labels) >= 4:
                    derived_rev = ".".join(reversed(oauth_labels))
                    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9+._-]*", derived_rev):
                        raise ValueError(
                            f"Derived OIDC redirect scheme from --oauth-client-id is invalid: {derived_rev!r}."
                        )

            project_root = args.project_root.resolve()
            if args.config_only:
                ext_cfg_dir = ensure_private_dir((args.config_dir or resolve_default_external_config_dir()).resolve())
                secrets_dir = ensure_private_dir((args.secrets_dir or (ext_cfg_dir / ".chaosterm-secrets")).resolve())
                if args.secrets_dir is None and args.config_dir is None:
                    migrate_legacy_repo_secrets_dir(project_root, secrets_dir)
                server_res_dir = ext_cfg_dir
                android_assets_dir = (
                    args.android_assets_dir.resolve()
                    if args.android_assets_dir is not None
                    else ensure_private_dir(ext_cfg_dir / "android-client")
                )
            else:
                if args.secrets_dir is not None:
                    secrets_dir = ensure_private_dir(args.secrets_dir.resolve())
                else:
                    secrets_dir = ensure_private_dir(resolve_default_secrets_dir().resolve())
                    migrate_legacy_repo_secrets_dir(project_root, secrets_dir)
                server_res_dir = (
                    args.server_resources_dir or (project_root / "chaos-server" / "src" / "main" / "resources")
                ).resolve()
                android_assets_dir = (args.android_assets_dir or resolve_default_android_assets_dir(project_root)).resolve()

            # 1. Generate ephemeral-CA-free 1-to-1 paired ECDSA P-256 (secp256r1) Server & Client PKCS#12 keystores
            staged_server_p12 = secrets_dir / "chaos-server-mtls.p12"
            staged_client_p12 = secrets_dir / "android-client-mtls.p12"

            san_spec = f"ip:{host_ip},ip:127.0.0.1,dns:chaos-terminal.local,dns:localhost"
            server_leaf = generate_ecdsa_p256_leaf_p12(
                output_p12=staged_server_p12,
                alias=SERVER_ALIAS,
                common_name="chaos-terminal-server",
                ext_key_usage="serverAuth",
                san_spec=san_spec,
            )
            client_leaf = generate_ecdsa_p256_leaf_p12(
                output_p12=staged_client_p12,
                alias=CLIENT_ALIAS,
                common_name="chaos-terminal-client",
                ext_key_usage="clientAuth",
                san_spec=None,
                legacy_android_pkcs12=True,
            )

            # 2. Ensure persistent Android APK Release Signing Keystore & compute SHA-1 / SHA-256 fingerprints
            if args.rotate_apk_keystore:
                print(
                    "[provision-and-lock] WARNING: Rotating the Android APK release signing keystore changes "
                    "Android 8+ Settings.Secure.ANDROID_ID (SSAID). Re-seal ALLOWED_PHONE_DEVICE_HASH via "
                    "--phone-diagnostic-code <XXXX-XXXX-XXXX-XXXX> after installing the newly signed APK.",
                    file=sys.stderr,
                )
            apk_signing = ensure_apk_release_keystore(secrets_dir=secrets_dir, rotate=args.rotate_apk_keystore)

            # 3. Copy partitioned keystores and write sealed chaosterm-lock.properties atomically (0600)
            ensure_private_dir(server_res_dir / "certs")
            ensure_private_dir(android_assets_dir / "certs")
            server_cert_target = server_res_dir / "certs" / "chaos-server-mtls.p12"
            android_cert_target = android_assets_dir / "certs" / "android-client-mtls.p12"
            write_private_bytes(server_cert_target, staged_server_p12.read_bytes())
            write_private_bytes(android_cert_target, staged_client_p12.read_bytes())

            server_entries: dict[str, str | int] = {
                "SCHEMA_VERSION": "1.0",
                "CHAOS_MODEL_LABEL": model_label,
                "CHAOS_NIC_INTERFACE": host_nic_iface,
                "CHAOS_SERVER_HOST": host_ip,
                "CHAOS_INTERNET_ENDPOINT": internet_endpoint,
                "CHAOS_SERVER_PORT": args.port,
                "PBKDF2_ALGORITHM": "PBKDF2WithHmacSHA256",
                "PBKDF2_ITERATIONS": iterations,
                "INSTALLATION_SALT_HEX": salt_hex,
                "CHAOS_HARDWARE_LOCK_HASH": host_hw_hash,
                "ALLOWED_PHONE_MAC_HASH": phone_mac_hash,
                "ALLOWED_PHONE_DEVICE_HASH": phone_dev_hash,
                "ALLOWED_OIDC_IDENTITY_HASH": oidc_id_hash,
                "OIDC_CLIENT_ID": oauth_client_id,
                "ANDROID_PACKAGE_NAME": args.package_name,
                "TLS_PROTOCOL": "TLSv1.3",
                "SERVER_KEYSTORE_RESOURCE": "certs/chaos-server-mtls.p12",
                "SERVER_KEYSTORE_TYPE": "PKCS12",
                "SERVER_KEY_ALIAS": SERVER_ALIAS,
                "SERVER_KEYSTORE_PASSWORD": server_leaf.keystore_password,
                "SERVER_SPKI_SHA256_HEX": server_leaf.spki_sha256_hex,
                "CLIENT_SPKI_SHA256_HEX": client_leaf.spki_sha256_hex,
            }
            if args.config_only:
                server_entries["SERVER_KEYSTORE_PATH"] = str(server_cert_target.resolve())

            server_props = format_java_properties(
                "chaos-terminal Sealed Server Hardware & mTLS Lock Configuration",
                server_entries,
            )
            server_lock_file = server_res_dir / "chaosterm-lock.properties"
            write_private_text(server_lock_file, server_props)

            android_props = format_java_properties(
                "chaos-terminal Sealed Android Client mTLS & Identity Pin Configuration",
                {
                    "SCHEMA_VERSION": "1.0",
                    "LOCKED_PRODUCTION_BUILD": "true",
                    "CHAOS_MODEL_LABEL": model_label,
                    "CHAOS_SERVER_HOST": host_ip,
                    "CHAOS_INTERNET_ENDPOINT": internet_endpoint,
                    "CHAOS_SERVER_PORT": args.port,
                    "PBKDF2_ALGORITHM": "PBKDF2WithHmacSHA256",
                    "PBKDF2_ITERATIONS": iterations,
                    "INSTALLATION_SALT_HEX": salt_hex,
                    "CHAOS_HARDWARE_LOCK_HASH": host_hw_hash,
                    "ALLOWED_PHONE_DEVICE_HASH": phone_dev_hash,
                    "ALLOWED_OIDC_IDENTITY_HASH": oidc_id_hash,
                    "OIDC_CLIENT_ID": oauth_client_id,
                    "ANDROID_PACKAGE_NAME": args.package_name,
                    "TLS_PROTOCOL": "TLSv1.3",
                    "CLIENT_KEYSTORE_ASSET": "certs/android-client-mtls.p12",
                    "CLIENT_KEYSTORE_TYPE": "PKCS12",
                    "CLIENT_KEY_ALIAS": CLIENT_ALIAS,
                    "CLIENT_KEYSTORE_PASSWORD": client_leaf.keystore_password,
                    "CLIENT_SPKI_SHA256_HEX": client_leaf.spki_sha256_hex,
                    "SERVER_SPKI_SHA256_HEX": server_leaf.spki_sha256_hex,
                },
            )
            android_lock_file = android_assets_dir / "chaosterm-lock.properties"
            write_private_text(android_lock_file, android_props)

            # Note: Tracked `android-app/src/main/AndroidManifest.xml` is NEVER mutated in-place (RETRO-CARBON-16).
            # `android-app/build-apk.sh` synthesizes `$BUILD_DIR/AndroidManifest.merged.xml` (`0600`) at build time.

            # 4. Print provisioned cryptographic summary & 15-second OIDC Provider Console OAuth setup card
            print("=== CHAOSTERMINAL PROVISIONING & SPKI SEAL COMPLETE ===")
            print(f"  Host Endpoint           : {host_ip}:{args.port} ({model_label})")
            print(f"  PBKDF2 Iterations       : {iterations}")
            print(f"  Server mTLS Keystore    : {server_cert_target} (ECDSA P-256 / secp256r1, CA:FALSE)")
            print(f"  Server Leaf SPKI SHA256 : {server_leaf.spki_sha256_hex}")
            print(f"  Client mTLS Keystore    : {android_cert_target} (ECDSA P-256 / secp256r1, CA:FALSE)")
            print(f"  Client Leaf SPKI SHA256 : {client_leaf.spki_sha256_hex}")
            print(f"  Sealed Server Lock File : {server_lock_file}")
            print(f"  Sealed Client Lock File : {android_lock_file}")
            print("")
            print("=== OIDC PROVIDER CONSOLE -> CREATE ANDROID OAUTH CLIENT ID (15s SETUP) ===")
            print(
                "  1. Open: OIDC Provider Console -> APIs & Services -> Credentials -> Create Credentials -> OAuth client ID"
            )
            print("  2. Application type     : Android")
            print(f"  3. Package name         : {args.package_name}")
            print(f"  4. SHA-1 fingerprint    : {apk_signing.sha1_colon}")
            print(f"  5. SHA-256 fingerprint  : {apk_signing.sha256_colon}")
            print("  6. Advanced settings    : Check 'Enable custom URI scheme' (REQUIRED for OAuth redirect!)")
            print(
                f"  (Signing keystore {'created' if apk_signing.created_new else 'reused'}: {apk_signing.keystore_path})"
            )
            print("==========================================================================")

            # 5. Trigger locked .jar + signed .apk build unless --skip-build or --config-only was specified
            if args.config_only:
                if args.backup_dir is not None or args.confirm_keystore_backup:
                    verify_apk_keystore_backup(
                        secrets_dir=secrets_dir,
                        apk_signing=apk_signing,
                        project_root=project_root,
                        backup_dir=args.backup_dir,
                        confirm_backup=args.confirm_keystore_backup,
                        backup_location=args.backup_location,
                        allow_interactive_prompt=False,
                    )
                print(
                    f"[provision-and-lock] --config-only complete; unsealed daemon JAR will auto-load {server_lock_file}."
                )
            elif not args.skip_build:
                verify_apk_keystore_backup(
                    secrets_dir=secrets_dir,
                    apk_signing=apk_signing,
                    project_root=project_root,
                    backup_dir=args.backup_dir,
                    confirm_backup=args.confirm_keystore_backup,
                    backup_location=args.backup_location,
                    allow_interactive_prompt=True,
                )
                run_locked_gradle_build(
                    project_root=project_root,
                    apk_signing=apk_signing,
                    gradle_tasks=args.gradle_tasks,
                    skip_tests=args.skip_tests,
                )
            else:
                if args.backup_dir is not None or args.confirm_keystore_backup:
                    verify_apk_keystore_backup(
                        secrets_dir=secrets_dir,
                        apk_signing=apk_signing,
                        project_root=project_root,
                        backup_dir=args.backup_dir,
                        confirm_backup=args.confirm_keystore_backup,
                        backup_location=args.backup_location,
                        allow_interactive_prompt=False,
                    )
                print("[provision-and-lock] --skip-build specified; skipped Maven & APK build execution.")

            return 0

        except (ValueError, RuntimeError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
            print(f"[provision-and-lock] ERROR: {exc}", file=sys.stderr)
            return 2


if __name__ == "__main__":
    raise SystemExit(main())
