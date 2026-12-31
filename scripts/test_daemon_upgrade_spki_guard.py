#!/usr/bin/env python3
"""Deterministic Cross-OS Daemon Auto-Upgrade & SPKI Pin-Preservation Guard Tests (#346).

Runs in two modes:
  1. Default (no flags): Unit & real-PKCS12 keystore SPKI-pin snapshot/preservation,
     idempotent re-upgrade, broken-JAR bounded-timeout auto-rollback, and SPKI drift fail-closed tests.
  2. `--live-jar <path-to-shaded-jar>`: Real isolated temp-dir E2E upgrade simulation using the
     built shaded `chaos-terminal-daemon.jar` stamped as vN (`3.20261230.0`) -> vN+1 (`3.20261230.1`)
     -> deliberate broken-JAR rollback -> idempotent re-upgrade, asserting identical SPKI pin
     fingerprint and live `--status-json` / `--version` readiness across every transition.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ct_version  # noqa: E402
import install_autostart as ia  # noqa: E402
import provision_and_lock as pal  # noqa: E402

SYNTHETIC_SALT_HEX = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
SYNTHETIC_HASH_HEX = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"


def _make_minimal_jar(path: Path, payload_marker: bytes, *, broken_main: bool = False) -> Path:
    manifest = "Manifest-Version: 1.0\n"
    if broken_main:
        manifest += "Main-Class: io.shafthq.chaosterm.server.NonExistentBrokenMain\n"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", manifest)
        zf.writestr("marker.bin", payload_marker)
    return path


def _write_private_lock_file(
    lock_path: Path,
    *,
    server_p12: Path,
    server_pass: str,
    client_spki_hex: str,
) -> None:
    ks_escaped = str(server_p12).replace("\\", "\\\\").replace(":", "\\:")
    content = (
        f"INSTALLATION_SALT_HEX={SYNTHETIC_SALT_HEX}\n"
        f"CHAOS_HARDWARE_LOCK_HASH={SYNTHETIC_HASH_HEX}\n"
        f"ALLOWED_PHONE_MAC_HASH={SYNTHETIC_HASH_HEX}\n"
        f"ALLOWED_PHONE_DEVICE_HASH={SYNTHETIC_HASH_HEX}\n"
        f"OIDC_IDENTITY_HASH={SYNTHETIC_HASH_HEX}\n"
        "OIDC_CLIENT_ID=0000000346-e2e.apps.example.invalid\n"
        f"CLIENT_SPKI_SHA256_HEX={client_spki_hex}\n"
        f"SERVER_KEYSTORE_PATH={ks_escaped}\n"
        f"SERVER_KEYSTORE_PASSWORD={server_pass}\n"
    )
    pal.write_private_text(lock_path, content)


def _provision_real_identity_dir(base_dir: Path) -> tuple[Path, pal.LeafKeystoreArtifact, pal.LeafKeystoreArtifact]:
    cfg_dir = base_dir / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    srv_p12 = cfg_dir / "chaos-server-mtls.p12"
    cli_p12 = cfg_dir / "android-client-mtls.p12"
    signing_p12 = cfg_dir / "android-release-signing.p12"

    srv_leaf = pal.generate_ecdsa_p256_leaf_p12(
        output_p12=srv_p12,
        alias="chaos-server",
        common_name="chaos-server-test-346",
        ext_key_usage="serverAuth",
    )
    cli_leaf = pal.generate_ecdsa_p256_leaf_p12(
        output_p12=cli_p12,
        alias="android-client",
        common_name="android-client-test-346",
        ext_key_usage="clientAuth",
    )
    pal.write_private_bytes(signing_p12, b"SYNTHETIC_RSA4096_SIGNING_KEYSTORE_346")
    lock_file = cfg_dir / "chaosterm-lock.properties"
    _write_private_lock_file(
        lock_file,
        server_p12=srv_p12,
        server_pass=srv_leaf.keystore_password,
        client_spki_hex=cli_leaf.spki_sha256_hex,
    )
    return lock_file, srv_leaf, cli_leaf


class DaemonUpgradeSpkiGuardTests(unittest.TestCase):
    def test_spki_snapshot_and_vN_to_vN1_upgrade_preserves_pins_and_signing_keystore(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ct-upg-spki-") as td:
            root = Path(td).resolve()
            home = root / "home"
            home.mkdir(parents=True, exist_ok=True)
            lock_file, srv_leaf, cli_leaf = _provision_real_identity_dir(root)

            snap = pal.snapshot_daemon_spki_identity(config_file=lock_file)
            self.assertEqual(snap["server_spki_sha256"], srv_leaf.spki_sha256_hex)
            self.assertEqual(snap["client_spki_sha256"], cli_leaf.spki_sha256_hex)
            self.assertIsNotNone(snap["signing_keystore_sha256"])

            jar_vn = _make_minimal_jar(root / "daemon-vN.jar", b"CALVER_3.20261230.0")
            jar_vn1 = _make_minimal_jar(root / "daemon-vN1.jar", b"CALVER_3.20261230.1")
            target_os = ia.detect_target_os("auto")
            ia.stage_persistent_daemon_jar(jar_vn, target_os, home_dir=home)

            restarts: list[Path] = []
            res = ia.supervised_upgrade_daemon_jar(
                source_jar=jar_vn1,
                target_os=target_os,
                java_bin=Path("java"),
                home_dir=home,
                config_file=lock_file,
                expected_sha256=ia.compute_file_sha256(jar_vn1),
                restart_callback=lambda p: restarts.append(p),
                health_probe=lambda _p: (True, "ok"),
                live_spki_probe_fn=lambda _p: srv_leaf.spki_sha256_hex,
            )
            self.assertTrue(res["upgraded"], res)
            self.assertFalse(res["rolled_back"])
            self.assertFalse(res["idempotent_noop"])
            self.assertTrue(res["spki_pin_preserved"])
            self.assertEqual(res["spki_sha256_before"], srv_leaf.spki_sha256_hex)
            self.assertEqual(res["spki_sha256_after"], srv_leaf.spki_sha256_hex)
            self.assertEqual(len(restarts), 1)
            self.assertEqual(
                ia.compute_file_sha256(Path(str(res["active_jar"]))),
                ia.compute_file_sha256(jar_vn1),
            )

            # Idempotent re-upgrade with identical CalVer JAR preserves .prev backup & SPKI pin.
            prev_backup_sha = ia.compute_file_sha256(Path(str(res["backup_jar"])))
            idem = ia.supervised_upgrade_daemon_jar(
                source_jar=jar_vn1,
                target_os=target_os,
                java_bin=Path("java"),
                home_dir=home,
                config_file=lock_file,
                restart_callback=lambda p: restarts.append(p),
                health_probe=lambda _p: (True, "ok"),
                live_spki_probe_fn=lambda _p: srv_leaf.spki_sha256_hex,
            )
            self.assertTrue(idem["upgraded"], idem)
            self.assertTrue(idem["idempotent_noop"])
            self.assertTrue(idem["spki_pin_preserved"])
            self.assertEqual(len(restarts), 1, "Idempotent noop must not trigger redundant daemon restart")
            self.assertEqual(ia.compute_file_sha256(Path(str(idem["backup_jar"]))), prev_backup_sha)

    def test_broken_jar_auto_rollback_within_bounded_timeout_preserves_spki_pin(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ct-upg-rb-") as td:
            root = Path(td).resolve()
            home = root / "home"
            home.mkdir(parents=True, exist_ok=True)
            lock_file, srv_leaf, _ = _provision_real_identity_dir(root)

            jar_good = _make_minimal_jar(root / "daemon-good.jar", b"GOOD_CALVER_JAR")
            jar_broken = _make_minimal_jar(root / "daemon-broken.jar", b"BROKEN_CALVER_JAR", broken_main=True)
            target_os = ia.detect_target_os("auto")
            ia.stage_persistent_daemon_jar(jar_good, target_os, home_dir=home)
            good_sha = ia.compute_file_sha256(jar_good)

            t0 = time.monotonic()
            res = ia.supervised_upgrade_daemon_jar(
                source_jar=jar_broken,
                target_os=target_os,
                java_bin=Path("java"),
                home_dir=home,
                config_file=lock_file,
                probe_timeout_seconds=1.5,
                health_probe=lambda p: (
                    (True, "ok")
                    if ia.compute_file_sha256(p) == good_sha
                    else (False, "simulated startup crash on broken JAR")
                ),
                live_spki_probe_fn=lambda _p: srv_leaf.spki_sha256_hex,
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 5.0)
            self.assertFalse(res["upgraded"])
            self.assertTrue(res["rolled_back"])
            self.assertTrue(res["restored_healthy"])
            self.assertTrue(res["spki_pin_preserved"])
            self.assertEqual(res["active_sha256"], good_sha)
            self.assertEqual(res["spki_sha256_before"], srv_leaf.spki_sha256_hex)
            self.assertEqual(res["spki_sha256_after"], srv_leaf.spki_sha256_hex)
            self.assertEqual(ia.compute_file_sha256(Path(str(res["active_jar"]))), good_sha)

    def test_spki_pin_drift_fails_closed_and_rolls_back(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ct-upg-drift-") as td:
            root = Path(td).resolve()
            home = root / "home"
            home.mkdir(parents=True, exist_ok=True)
            lock_file, srv_leaf, _ = _provision_real_identity_dir(root)

            jar_v1 = _make_minimal_jar(root / "daemon-v1.jar", b"V1")
            jar_v2 = _make_minimal_jar(root / "daemon-v2.jar", b"V2")
            target_os = ia.detect_target_os("auto")
            ia.stage_persistent_daemon_jar(jar_v1, target_os, home_dir=home)
            v1_sha = ia.compute_file_sha256(jar_v1)

            rogue_spki = hashlib.sha256(b"rogue-mitm-spki").hexdigest()
            res = ia.supervised_upgrade_daemon_jar(
                source_jar=jar_v2,
                target_os=target_os,
                java_bin=Path("java"),
                home_dir=home,
                config_file=lock_file,
                health_probe=lambda _p: (True, "ok"),
                live_spki_probe_fn=lambda p: (
                    srv_leaf.spki_sha256_hex if ia.compute_file_sha256(p) == v1_sha else rogue_spki
                ),
            )
            self.assertFalse(res["upgraded"])
            self.assertTrue(res["rolled_back"])
            self.assertTrue(res["restored_healthy"])
            self.assertTrue(res["spki_pin_preserved"])
            self.assertIn("SPKI pin preservation check failed", str(res["reason"]))
            self.assertEqual(ia.compute_file_sha256(Path(str(res["active_jar"]))), v1_sha)

    def test_probe_fails_closed_on_missing_spki_prefix_and_rejects_symlink_backup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ct-upg-hardening-") as td:
            root = Path(td).resolve()
            home = root / "home"
            home.mkdir(parents=True, exist_ok=True)
            target_os = ia.detect_target_os("auto")
            jar_v1 = _make_minimal_jar(root / "daemon-v1.jar", b"V1")
            jar_v2 = _make_minimal_jar(root / "daemon-v2.jar", b"V2")
            active_jar = ia.stage_persistent_daemon_jar(jar_v1, target_os, home_dir=home)

            # Fail-closed when expected_server_spki_sha256 is set but --status-json omits serverSpkiPinPrefix
            ok, detail = ia.probe_daemon_readiness(
                java_bin=Path("java"),
                daemon_jar=active_jar,
                expected_server_spki_sha256="a" * 64,
                runner=lambda *_a, **_kw: subprocess.CompletedProcess(
                    [], 0, stdout='{"status":"HEALTHY","version":"3.20261230.0","serverSpkiPinPrefix":""}', stderr=""
                ),
            )
            self.assertFalse(ok)
            self.assertIn("missing or invalid serverSpkiPinPrefix", detail)

            # Fail-closed on short (<16 hex) prefix
            ok_short, detail_short = ia.probe_daemon_readiness(
                java_bin=Path("java"),
                daemon_jar=active_jar,
                expected_server_spki_sha256="a" * 64,
                runner=lambda *_a, **_kw: subprocess.CompletedProcess(
                    [], 0, stdout='{"status":"HEALTHY","version":"3.20261230.0","serverSpkiPinPrefix":"aaaa"}', stderr=""
                ),
            )
            self.assertFalse(ok_short)
            self.assertIn("missing or invalid serverSpkiPinPrefix", detail_short)

            # Symlinked .prev backup must be rejected before swap (never delete active JAR)
            if os.name != "nt":
                backup_jar = active_jar.with_name(active_jar.name + ".prev")
                decoy = root / "decoy.jar"
                decoy.write_bytes(b"DECOY")
                backup_jar.symlink_to(decoy)
                with self.assertRaises(RuntimeError) as ctx:
                    ia.supervised_upgrade_daemon_jar(
                        source_jar=jar_v2,
                        target_os=target_os,
                        java_bin=Path("java"),
                        home_dir=home,
                        health_probe=lambda _p: (True, "ok"),
                    )
                self.assertIn("Refusing symlinked backup JAR", str(ctx.exception))
                self.assertTrue(active_jar.is_file())


def run_live_jar_e2e_simulation(live_jar: Path) -> None:
    """Real isolated temp-dir E2E using the actual shaded chaos-terminal-daemon.jar."""
    live_jar = live_jar.expanduser().resolve()
    if not live_jar.is_file():
        raise SystemExit(f"ERROR: --live-jar not found: {live_jar}")
    java_bin = ia.resolve_java_binary(None)
    target_os = ia.detect_target_os("auto")

    with tempfile.TemporaryDirectory(prefix="ct-live-upg-e2e-") as td:
        root = Path(td).resolve()
        home = root / "home"
        home.mkdir(parents=True, exist_ok=True)
        lock_file, srv_leaf, _ = _provision_real_identity_dir(root)

        jar_vn = root / "chaos-terminal-v3.20261230.0-daemon.jar"
        jar_vn1 = root / "chaos-terminal-v3.20261230.1-daemon.jar"
        shutil.copy2(live_jar, jar_vn)
        shutil.copy2(live_jar, jar_vn1)

        meta_vn = root / "meta-vn.json"
        meta_vn1 = root / "meta-vn1.json"
        base_meta = {
            "schema_version": 1,
            "product": "chaos-terminal",
            "major": 3,
            "commit_sha": "a" * 40,
            "commit_date_utc": "2026-12-30",
            "commit_timestamp_utc": "2026-12-30T00:00:00Z",
        }
        meta_vn.write_text(
            json.dumps({**base_meta, "version": "3.20261230.0", "commit_index": 0, "android_version_code": 300363000}),
            encoding="utf-8",
        )
        meta_vn1.write_text(
            json.dumps({**base_meta, "version": "3.20261230.1", "commit_index": 1, "android_version_code": 300363001}),
            encoding="utf-8",
        )
        ct_version.embed_release_meta_in_jar(jar_vn, meta_vn)
        ct_version.embed_release_meta_in_jar(jar_vn1, meta_vn1)

        broken_jar = _make_minimal_jar(root / "chaos-terminal-broken.jar", b"DELIBERATELY_BROKEN", broken_main=True)

        # Stage initial vN JAR and assert live --version & --status-json SPKI pin
        active_jar = ia.stage_persistent_daemon_jar(jar_vn, target_os, home_dir=home)
        ver_v0 = subprocess.run(
            [str(java_bin), "-jar", str(active_jar), "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        assert "ChaosTerminal server v3.20261230.0 " in ver_v0.stdout, ver_v0.stdout
        status_v0 = subprocess.run(
            [str(java_bin), "-jar", str(active_jar), "--status-json", "--config", str(lock_file)],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        status_v0_json = json.loads(status_v0.stdout)
        assert status_v0_json.get("version") == "3.20261230.0", status_v0_json
        assert status_v0_json.get("serverSpkiPinPrefix") == srv_leaf.spki_sha256_hex[:16], status_v0_json

        # 1. Upgrade vN -> vN+1 with SPKI pin guard + CalVer expectation
        upg_res = ia.supervised_upgrade_daemon_jar(
            source_jar=jar_vn1,
            target_os=target_os,
            java_bin=java_bin,
            home_dir=home,
            config_file=lock_file,
            expected_sha256=ia.compute_file_sha256(jar_vn1),
            probe_timeout_seconds=15.0,
            expected_version="3.20261230.1",
        )
        assert upg_res["upgraded"] is True, upg_res
        assert upg_res["rolled_back"] is False, upg_res
        assert upg_res["spki_pin_preserved"] is True, upg_res
        assert upg_res["spki_sha256_before"] == srv_leaf.spki_sha256_hex, upg_res
        assert upg_res["spki_sha256_after"] == srv_leaf.spki_sha256_hex, upg_res

        # 2. Deliberate broken-JAR upgrade -> auto-rollback within bounded timeout -> vN+1 & SPKI preserved
        t0 = time.monotonic()
        rb_res = ia.supervised_upgrade_daemon_jar(
            source_jar=broken_jar,
            target_os=target_os,
            java_bin=java_bin,
            home_dir=home,
            config_file=lock_file,
            probe_timeout_seconds=10.0,
        )
        elapsed = time.monotonic() - t0
        assert elapsed < 25.0, f"Rollback exceeded bounded window: {elapsed:.2f}s"
        assert rb_res["upgraded"] is False, rb_res
        assert rb_res["rolled_back"] is True, rb_res
        assert rb_res["restored_healthy"] is True, rb_res
        assert rb_res["spki_pin_preserved"] is True, rb_res
        assert rb_res["spki_sha256_after"] == srv_leaf.spki_sha256_hex, rb_res

        # Verify restored JAR still executes --status-json with v3.20261230.1 and identical SPKI pin
        status_after = subprocess.run(
            [str(java_bin), "-jar", str(active_jar), "--status-json", "--config", str(lock_file)],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        status_after_json = json.loads(status_after.stdout)
        assert status_after_json.get("version") == "3.20261230.1", status_after_json
        assert status_after_json.get("serverSpkiPinPrefix") == srv_leaf.spki_sha256_hex[:16], status_after_json

        # 3. Idempotent re-upgrade vN+1 -> vN+1
        idem_res = ia.supervised_upgrade_daemon_jar(
            source_jar=jar_vn1,
            target_os=target_os,
            java_bin=java_bin,
            home_dir=home,
            config_file=lock_file,
            probe_timeout_seconds=15.0,
            expected_version="3.20261230.1",
        )
        assert idem_res["upgraded"] is True, idem_res
        assert idem_res["idempotent_noop"] is True, idem_res
        assert idem_res["spki_pin_preserved"] is True, idem_res

    print(
        f"OK: Live shaded-JAR daemon upgrade + SPKI pin-preservation + broken-JAR rollback E2E passed "
        f"(os={platform.system()}, v3.20261230.0 -> v3.20261230.1 -> rollback -> idempotent)"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Daemon auto-upgrade & SPKI pin-preservation guard tests.")
    parser.add_argument(
        "--live-jar",
        type=Path,
        default=None,
        help="Optional shaded chaos-terminal-daemon.jar path for live CalVer upgrade + rollback E2E simulation.",
    )
    args, remaining = parser.parse_known_args()
    if args.live_jar is not None:
        run_live_jar_e2e_simulation(args.live_jar)
        return 0
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(DaemonUpgradeSpkiGuardTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
