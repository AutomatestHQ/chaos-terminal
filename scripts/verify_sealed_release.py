#!/usr/bin/env python3
"""
verify_sealed_release.py — Reproducible Sealed Release & Drive Bundle Verifier for ChaosTerminal.

Validates plain-text `SHA256SUMS.txt` checksums, non-empty artifact sizes, archive purity,
cross-OS bridge / APK signature structure, duplicate non-plaintext checksum artifacts (e.g.
`.docx` shadow files), and a strict protected-asset allowlist before planning or applying any
stale-version cleanup.

Python 3.10+ standard library only (zero external pip dependencies, zero `shell=True`).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import fnmatch
import hashlib
import hmac
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import zipfile

SEMVER_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+(?:[.-][0-9A-Za-z.-]+)?$")
EMBEDDED_VERSION_RE = re.compile(
    r"(?:^|[-_])(v\d+\.\d+\.\d+(?:-(?:alpha|beta|rc|pre|dev)[0-9A-Za-z.]*)?)(?=[-_.]|$)"
)
SHA256SUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")

PROTECTED_ASSET_GLOBS: tuple[str, ...] = (
    "android-release-signing.*",
    "chaos-terminal-device-and-seal-bundle.json",
    "chaosterm-lock.properties",
    "lock-bundle*.json",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "SHA256SUMS.txt",
)

FORBIDDEN_ARCHIVE_ENTRY_NAMES: frozenset[str] = frozenset(
    {
        "chaosterm-lock.properties",
        "lock-bundle.json",
        "pairing.yaml",
        "devices.json",
        "host-dock-seal.hmac",
        "runtime-status.json",
    }
)

FORBIDDEN_ARCHIVE_SUFFIXES: tuple[str, ...] = (".p12", ".pfx", ".jks", ".keystore", ".pem")

SEALED_APK_ALLOWED_ENTRIES: frozenset[str] = frozenset(
    {
        "assets/chaosterm-lock.properties",
        "assets/certs/android-client-mtls.p12",
    }
)

REQUIRED_DAEMON_BRIDGES: frozenset[str] = frozenset(
    {
        "bridges/windows_conpty_bridge.ps1",
        "bridges/windows_desktop_attach.ps1",
        "bridges/posix_desktop_attach.py",
        "bridges/posix_pty_bridge.py",
        "bridges/tmux_raw_bridge.py",
    }
)


@dataclass(frozen=True)
class ChecksumEntry:
    sha256: str
    filename: str


@dataclass(frozen=True)
class ArtifactCheckResult:
    filename: str
    size_bytes: int
    expected_sha256: str
    actual_sha256: str
    kind: str
    signature_verified: bool | None
    errors: tuple[str, ...] = ()


@dataclass
class BundleVerificationReport:
    ok: bool
    bundle_dir: str
    release_tag: str | None
    checksum_file: str
    shadow_checksum_artifacts: list[str] = field(default_factory=list)
    verified_artifacts: list[ArtifactCheckResult] = field(default_factory=list)
    prune_candidates: list[str] = field(default_factory=list)
    preserved_protected_assets: list[str] = field(default_factory=list)
    pruned_files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def is_protected_asset(filename: str) -> bool:
    """Return True if `filename` matches the immutable signing/seal protected-asset allowlist."""
    base_lower = Path(filename).name.lower()
    return any(fnmatch.fnmatchcase(base_lower, pat.lower()) for pat in PROTECTED_ASSET_GLOBS)


def is_shadow_checksum_artifact(filename: str, canonical_checksum: str = "SHA256SUMS.txt") -> bool:
    """Return True for duplicate or non-plaintext checksum documents (e.g. `SHA256SUMS-v4.2.4.docx`)."""
    base = Path(filename).name
    if base == Path(canonical_checksum).name:
        return False
    return base.lower().startswith("sha256sums")


def validate_safe_relative_filename(raw_name: str) -> str:
    """Validate that a checksum/inventory entry filename is a clean relative path without traversal."""
    cleaned = raw_name.strip()
    if not cleaned or cleaned in (".", "./") or cleaned.startswith("/") or "\\" in cleaned:
        raise ValueError(f"Unsafe or non-relative checksum entry path: {raw_name!r}")
    if len(cleaned) >= 2 and cleaned[1] == ":":
        raise ValueError(f"Drive-prefixed checksum entry path is forbidden: {raw_name!r}")
    segments = cleaned.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        raise ValueError(f"Path traversal or empty segment in entry: {raw_name!r}")
    posix = PurePosixPath(cleaned)
    if posix.is_absolute() or ".." in posix.parts or "." in posix.parts:
        raise ValueError(f"Path traversal segment in checksum entry: {raw_name!r}")
    return posix.as_posix()


def parse_sha256sums_text(text: str) -> list[ChecksumEntry]:
    """Parse plain-text `sha256sum` output strictly, rejecting malformed lines or duplicate entries."""
    entries: list[ChecksumEntry] = []
    seen_names: set[str] = set()
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        m = SHA256SUM_LINE_RE.fullmatch(line)
        if not m:
            raise ValueError(f"SHA256SUMS.txt:{lineno}: malformed checksum line: {line!r}")
        digest = m.group(1).lower()
        rel_name = validate_safe_relative_filename(m.group(2))
        if rel_name in seen_names:
            raise ValueError(f"SHA256SUMS.txt:{lineno}: duplicate filename {rel_name!r}")
        seen_names.add(rel_name)
        entries.append(ChecksumEntry(sha256=digest, filename=rel_name))
    if not entries:
        raise ValueError("SHA256SUMS.txt contains zero artifact entries.")
    return entries


def compute_file_sha256(path: Path) -> tuple[str, int]:
    """Stream-compute SHA-256 hex digest and byte length of a regular non-symlinked file."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked artifact: {path}")
    if not path.is_file():
        raise ValueError(f"Missing artifact file: {path}")
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            hasher.update(chunk)
            total += len(chunk)
    return hasher.hexdigest(), total


def _check_zip_entries_clean(
    zf: zipfile.ZipFile,
    label: str,
    *,
    allow_sealed_apk_entries: bool = False,
) -> list[str]:
    errors: list[str] = []
    seen_sealed_allowed: set[str] = set()
    for info in zf.infolist():
        raw_member = getattr(info, "orig_filename", info.filename)
        if allow_sealed_apk_entries and raw_member == info.filename and info.filename in SEALED_APK_ALLOWED_ENTRIES:
            if info.filename in seen_sealed_allowed:
                errors.append(f"{label}: archive contains duplicate sealed APK entry {info.filename!r}")
            else:
                seen_sealed_allowed.add(info.filename)
            continue
        lower_name = info.filename.lower().replace("\\", "/")
        parts = PurePosixPath(lower_name).parts
        base_name = PurePosixPath(lower_name).name
        if (
            base_name in FORBIDDEN_ARCHIVE_ENTRY_NAMES
            or ".chaosterm-secrets" in parts
            or fnmatch.fnmatchcase(base_name, "lock-bundle*.json")
            or fnmatch.fnmatchcase(base_name, "server-retrospective.ndjson*")
            or base_name == "chaos-terminal-device-and-seal-bundle.json"
        ):
            errors.append(f"{label}: archive contains forbidden secret/config entry {info.filename!r}")
        if lower_name.endswith(FORBIDDEN_ARCHIVE_SUFFIXES):
            errors.append(f"{label}: archive contains forbidden key/cert entry {info.filename!r}")
    return errors


def _verify_archive_artifact(
    artifact_path: Path,
    *,
    verify_signatures: bool = False,
    sealed_apk: bool = False,
) -> tuple[str, bool | None, list[str]]:
    """Inspect `.jar`, `.apk`, or `.zip` release artifacts for structure, purity, and optional signature."""
    suffix = artifact_path.suffix.lower()
    errors: list[str] = []
    sig_verified: bool | None = None

    if suffix not in (".jar", ".apk", ".zip"):
        return ("file", None, errors)

    try:
        with zipfile.ZipFile(artifact_path, "r") as zf:
            bad_member = zf.testzip()
            if bad_member is not None:
                errors.append(f"{artifact_path.name}: corrupt ZIP member {bad_member!r}")
            names = set(zf.namelist())
            errors.extend(
                _check_zip_entries_clean(
                    zf,
                    artifact_path.name,
                    allow_sealed_apk_entries=(sealed_apk and suffix == ".apk"),
                )
            )

            if suffix == ".jar":
                missing_bridges = sorted(REQUIRED_DAEMON_BRIDGES - names)
                if missing_bridges:
                    errors.append(
                        f"{artifact_path.name}: daemon JAR missing cross-OS bridges: {missing_bridges}"
                    )
            elif suffix == ".apk":
                for required in ("AndroidManifest.xml", "classes.dex"):
                    if required not in names:
                        errors.append(f"{artifact_path.name}: APK missing {required}")
                has_v1_sig = any(
                    n.startswith("META-INF/") and n.upper().endswith((".RSA", ".EC", ".DSA"))
                    for n in names
                )
                if not has_v1_sig and not verify_signatures:
                    # Modern v2/v3 APK Signing Block sits outside ZIP entries; confirm with apksigner when present.
                    pass
    except zipfile.BadZipFile as exc:
        return (suffix.lstrip("."), None, [f"{artifact_path.name}: invalid ZIP archive ({exc})"])

    if suffix == ".apk" and verify_signatures:
        apksigner_bin = shutil.which("apksigner")
        if apksigner_bin:
            proc = subprocess.run(
                [apksigner_bin, "verify", "--verbose", str(artifact_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            sig_verified = proc.returncode == 0
            if not sig_verified:
                detail = (proc.stderr or proc.stdout).strip()
                errors.append(f"{artifact_path.name}: apksigner verify failed: {detail}")
        else:
            errors.append(f"{artifact_path.name}: --verify-signatures requested but `apksigner` is not on PATH")

    if suffix == ".jar" and verify_signatures:
        jarsigner_bin = shutil.which("jarsigner")
        if jarsigner_bin:
            proc = subprocess.run(
                [jarsigner_bin, "-verify", "-strict", str(artifact_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".lower()
            sig_verified = (
                proc.returncode == 0
                and "jar verified" in combined
                and "jar is unsigned" not in combined
            )
            if not sig_verified:
                detail = (proc.stderr or proc.stdout).strip()
                errors.append(f"{artifact_path.name}: jarsigner -verify failed: {detail}")
        else:
            errors.append(f"{artifact_path.name}: --verify-signatures requested but `jarsigner` is not on PATH")

    return (suffix.lstrip("."), sig_verified, errors)


def _extract_embedded_version(filename: str) -> str | None:
    match = EMBEDDED_VERSION_RE.search(filename)
    return match.group(1) if match else None


def _matches_release_tag(filename: str, release_tag: str) -> bool:
    return re.search(rf"(?:^|[-_]){re.escape(release_tag)}(?=[-_.]|$)", filename) is not None


def plan_stale_prune_candidates(
    entries: list[str],
    *,
    active_filenames: set[str],
    release_tag: str | None,
    canonical_checksum: str = "SHA256SUMS.txt",
) -> tuple[list[str], list[str]]:
    """
    Determine stale release artifacts and shadow checksum files eligible for cleanup while
    strictly preserving protected assets (`android-release-signing.*`, device seal bundles,
    and active release files).
    """
    prune: list[str] = []
    preserved: list[str] = []

    for name in sorted(set(entries)):
        base = Path(name).name
        if is_protected_asset(base) or base in active_filenames or name in active_filenames:
            if is_protected_asset(base):
                preserved.append(name)
            continue

        if is_shadow_checksum_artifact(base, canonical_checksum=canonical_checksum):
            prune.append(name)
            continue

        if release_tag is not None:
            if _matches_release_tag(base, release_tag):
                continue
            found_ver = _extract_embedded_version(base)
            if found_ver is not None and found_ver != release_tag:
                prune.append(name)

    return prune, preserved


def verify_bundle_directory(
    bundle_dir: Path,
    *,
    release_tag: str | None = None,
    checksum_filename: str = "SHA256SUMS.txt",
    verify_signatures: bool = False,
    allow_shadow_checksums: bool = False,
    rclone_lsjson_path: Path | None = None,
    apply_prune: bool = False,
    sealed_apk: bool = False,
) -> BundleVerificationReport:
    """
    Verify a local sealed release directory (and optional `rclone lsjson` Drive inventory)
    against `SHA256SUMS.txt`, returning a structured report and safe prune plan.
    """
    resolved_dir = bundle_dir.expanduser().resolve()
    try:
        safe_checksum_name = validate_safe_relative_filename(checksum_filename)
    except ValueError as exc:
        report = BundleVerificationReport(
            ok=False,
            bundle_dir=str(resolved_dir),
            release_tag=release_tag,
            checksum_file=str(checksum_filename),
        )
        report.errors.append(str(exc))
        return report

    checksum_path = resolved_dir / safe_checksum_name
    report = BundleVerificationReport(
        ok=False,
        bundle_dir=str(resolved_dir),
        release_tag=release_tag,
        checksum_file=str(checksum_path),
    )

    if release_tag is not None and not SEMVER_TAG_RE.fullmatch(release_tag):
        report.errors.append(f"Invalid --version tag {release_tag!r}; expected vX.Y.Z.")
        return report

    if not resolved_dir.is_dir() or resolved_dir.is_symlink():
        report.errors.append(f"Bundle directory does not exist or is a symlink: {resolved_dir}")
        return report

    if checksum_path.is_symlink() or not checksum_path.is_file():
        report.errors.append(f"Required plain-text checksum file missing or symlinked: {checksum_path}")
        return report
    try:
        checksum_path.resolve().relative_to(resolved_dir)
    except ValueError:
        report.errors.append(f"Checksum file escapes bundle directory: {checksum_filename!r}")
        return report

    local_entries = sorted(p.name for p in resolved_dir.iterdir() if p.is_file() or p.is_symlink())
    inventory_names = list(local_entries)

    if rclone_lsjson_path is not None:
        try:
            raw_ls = json.loads(rclone_lsjson_path.read_text(encoding="utf-8"))
            if not isinstance(raw_ls, list):
                raise ValueError("rclone lsjson payload must be a JSON array")
            for item in raw_ls:
                if isinstance(item, dict) and not item.get("IsDir", False):
                    raw_remote_name = str(item.get("Path") or item.get("Name") or "").strip()
                    if raw_remote_name:
                        safe_remote = validate_safe_relative_filename(raw_remote_name)
                        if safe_remote not in inventory_names:
                            inventory_names.append(safe_remote)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            report.errors.append(f"Failed to read --rclone-lsjson {rclone_lsjson_path}: {exc}")
            return report

    shadow_files = sorted(
        name
        for name in inventory_names
        if is_shadow_checksum_artifact(name, canonical_checksum=safe_checksum_name)
    )
    report.shadow_checksum_artifacts = shadow_files
    if shadow_files and not allow_shadow_checksums:
        report.errors.append(
            f"Non-canonical / duplicate checksum artifact(s) present alongside {safe_checksum_name}: {shadow_files}"
        )

    try:
        checksum_entries = parse_sha256sums_text(checksum_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        report.errors.append(str(exc))
        return report

    active_filenames: set[str] = {safe_checksum_name}
    for entry in checksum_entries:
        active_filenames.add(entry.filename)
        target_path = (resolved_dir / entry.filename).resolve()
        try:
            target_path.relative_to(resolved_dir)
        except ValueError:
            report.errors.append(f"Checksum entry escapes bundle directory: {entry.filename!r}")
            continue

        try:
            actual_sha256, size_bytes = compute_file_sha256(resolved_dir / entry.filename)
        except ValueError as exc:
            report.errors.append(str(exc))
            continue

        item_errors: list[str] = []
        if size_bytes <= 0:
            item_errors.append(f"{entry.filename}: zero-byte artifact is forbidden")
        if not hmac.compare_digest(actual_sha256, entry.sha256):
            item_errors.append(
                f"{entry.filename}: SHA-256 mismatch (expected {entry.sha256}, got {actual_sha256})"
            )

        kind, sig_ok, archive_errors = _verify_archive_artifact(
            target_path, verify_signatures=verify_signatures, sealed_apk=sealed_apk
        )
        item_errors.extend(archive_errors)
        report.errors.extend(item_errors)
        report.verified_artifacts.append(
            ArtifactCheckResult(
                filename=entry.filename,
                size_bytes=size_bytes,
                expected_sha256=entry.sha256,
                actual_sha256=actual_sha256,
                kind=kind,
                signature_verified=sig_ok,
                errors=tuple(item_errors),
            )
        )

    prune_candidates, preserved = plan_stale_prune_candidates(
        inventory_names,
        active_filenames=active_filenames,
        release_tag=release_tag,
        canonical_checksum=safe_checksum_name,
    )
    report.prune_candidates = prune_candidates
    report.preserved_protected_assets = preserved

    # Fail closed: never execute deletions if any verification error occurred (other than shadow files being cleaned).
    blocking_errors = [
        err for err in report.errors
        if not (apply_prune and allow_shadow_checksums and "Non-canonical / duplicate checksum" in err)
    ]
    if apply_prune and blocking_errors:
        report.errors.append("Refusing --apply-prune because release bundle verification failed.")
        report.ok = False
        return report

    if apply_prune:
        for cand in prune_candidates:
            safe_cand = validate_safe_relative_filename(cand)
            if is_protected_asset(safe_cand) or safe_cand in active_filenames:
                raise RuntimeError(f"Protected asset safety violation for {cand!r}")
            cand_path = resolved_dir / safe_cand
            # Ensure no symlinked parent directories and resolved path remains strictly inside resolved_dir.
            parent_cursor = cand_path.parent
            while parent_cursor != resolved_dir:
                if parent_cursor.is_symlink():
                    raise RuntimeError(f"Refusing to prune inside symlinked parent directory: {parent_cursor}")
                parent_cursor = parent_cursor.parent
            if cand_path.is_symlink():
                continue
            if cand_path.exists():
                cand_resolved = cand_path.resolve()
                try:
                    cand_resolved.relative_to(resolved_dir)
                except ValueError as exc:
                    raise RuntimeError(f"Prune target escapes bundle directory: {cand!r}") from exc
                if cand_path.is_file():
                    cand_path.unlink()
                    report.pruned_files.append(safe_cand)

    report.ok = len(report.errors) == 0
    return report


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify ChaosTerminal sealed release / Drive staging bundles against plain-text "
            "`SHA256SUMS.txt` and plan/apply protected-asset-safe cleanup of stale versions."
        )
    )
    parser.add_argument(
        "--bundle-dir",
        type=Path,
        required=True,
        help="Path to local release / Drive-synced bundle directory containing SHA256SUMS.txt.",
    )
    parser.add_argument(
        "--version",
        dest="release_tag",
        help="Active semantic release tag (e.g. v4.2.4) used to classify older versioned assets as stale.",
    )
    parser.add_argument(
        "--checksum-file",
        default="SHA256SUMS.txt",
        help="Plain-text SHA-256 manifest filename inside --bundle-dir (default: SHA256SUMS.txt).",
    )
    parser.add_argument(
        "--rclone-lsjson",
        type=Path,
        help="Optional offline JSON file produced by `rclone lsjson gdrive:chaos-terminal/` for remote inventory checks.",
    )
    parser.add_argument(
        "--verify-signatures",
        action="store_true",
        help="Run `apksigner verify` / `jarsigner -verify` on APK/JAR entries when available on PATH.",
    )
    parser.add_argument(
        "--allow-shadow-checksums",
        action="store_true",
        help="Allow duplicate non-plaintext checksum files (e.g. SHA256SUMS-*.docx) during dry-run/prune planning.",
    )
    parser.add_argument(
        "--apply-prune",
        action="store_true",
        help="Delete verified stale/shadow files inside --bundle-dir (never deletes protected signing/seal assets).",
    )
    parser.add_argument(
        "--sealed",
        action="store_true",
        help="Allow exact owner-sealed APK entries (assets/chaosterm-lock.properties, assets/certs/android-client-mtls.p12) inside APKs only.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured verification report as JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    report = verify_bundle_directory(
        args.bundle_dir,
        release_tag=args.release_tag,
        checksum_filename=args.checksum_file,
        verify_signatures=args.verify_signatures,
        allow_shadow_checksums=args.allow_shadow_checksums,
        rclone_lsjson_path=args.rclone_lsjson,
        apply_prune=args.apply_prune,
        sealed_apk=args.sealed,
    )

    if args.json:
        payload = asdict(report)
        print(json.dumps(payload, indent=2))
    else:
        status = "PASS" if report.ok else "FAIL"
        print(
            f"[verify-sealed-release] {status}: {len(report.verified_artifacts)} artifact(s) checked "
            f"in {report.bundle_dir}"
        )
        if report.preserved_protected_assets:
            print(
                "[verify-sealed-release] Protected assets preserved: "
                + ", ".join(report.preserved_protected_assets)
            )
        if report.prune_candidates:
            action_label = "Pruned" if args.apply_prune and report.ok else "Prune candidates (dry-run)"
            print(f"[verify-sealed-release] {action_label}: {', '.join(report.prune_candidates)}")
        for err in report.errors:
            print(f"[verify-sealed-release] ERROR: {err}", file=sys.stderr)

    return 0 if report.ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
