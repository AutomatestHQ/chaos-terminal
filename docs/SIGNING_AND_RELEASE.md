# Chaos Terminal — Standalone Signing, Multi-Device Sealing & Default Release Guide

Standalone, zero-secret manual for building, sealing, signing, verifying, and releasing **Chaos Terminal** (`io.shafthq.chaosterm.android`, `chaos-terminal-daemon.jar`), multi-device pairing configurations, and zero-secret `xtool` iOS `.ipa` archives.

## 1. Release Governance & Security Invariants

1. **Default Release-on-Change Rule:** Whenever new work merges to `main`, derive the commit-derived CalVer release (`4.<YYYYMMDD>.<INDEX>`), build and sign the sealed Android APK + shaded `chaos-terminal-daemon.jar` companion bundle, verify `apksigner` and `SHA256SUMS.txt`, hot-upgrade the workstation daemon without terminating active `tmux` sessions (`KillMode=process`), and upload verified artifacts before archiving superseded builds.
2. **Commit-Derived CalVer & Invertible `versionCode`:**
   - Format: `4.<YYYYMMDD>.<INDEX>` (UTC committer date on non-shallow `--first-parent` `main`, 0-based `.0` index) resolved by `scripts/ct_version.py`.
   - Invertible 32-bit `versionCode = 4 * 100_000_000 + utc_days_since_2026_01_01 * 1_000 + INDEX`.
3. **Zero-Relogin Signing & Hardware Seal Hygiene (`CWE-798` / `CWE-214`):**
   - Keep the permanent `RSA-4096` PKCS#12 Android release keystore (`0600`) strictly outside git (for example, `~/.config/chaos-terminal/.chaosterm-secrets/android-release-signing.p12` + `android-release-signing.json`).
   - Reuse the exact same signing certificate across every release so `package="io.shafthq.chaosterm.android"` upgrades in place (`adb install -r`) without clearing StrongBox/TEE Keystore credentials or OIDC tokens.
   - Never commit `.chaosterm-secrets/**`, `*.p12`, `chaosterm-lock.properties`, `devices.json`, `*.apk`, or `*.idsig`, and never mutate tracked `AndroidManifest.xml`.

## 2. One-Time Signing & mTLS Provisioning (New Maintainers Only)

Skip this section when upgrading an existing paired workstation and mobile fleet—always reuse your existing `0600` `.p12` keystores and lock files.

```bash
install -d -m 0700 "$HOME/.config/chaos-terminal/.chaosterm-secrets"
python3 scripts/provision_and_lock.py --help
```

To generate a fresh `RSA-4096` PKCS#12 Android release signing keystore outside the repository:

```bash
umask 077
CT_PASS="$(openssl rand -base64 32)"
CT_PASS="$CT_PASS" keytool -genkeypair -storetype PKCS12 \
  -keystore "$HOME/.config/chaos-terminal/.chaosterm-secrets/android-release-signing.p12" \
  -storepass:env CT_PASS -keypass:env CT_PASS \
  -alias chaosterm-release -keyalg RSA -keysize 4096 -validity 9125 \
  -dname "CN=Chaos Terminal Release, O=Automatest"
```

## 3. Multi-Device Pairing (`devices.json` + Workstation Fleet Descriptor)

To pair multiple mobile devices concurrently (whether each device uses an individual client certificate or a shared client certificate with distinct per-device hardware seal & MAC hashes), store `0600` `~/.config/chaos-terminal/devices.json` alongside `chaosterm-lock.properties`:

```json
{
  "schemaVersion": 1,
  "devices": [
    {
      "deviceId": "mobile-primary",
      "label": "Primary Android",
      "osFamily": "android",
      "clientSpkiSha256Hex": "<64-hex-client-leaf-spki-sha256>",
      "deviceSealHashHex": "<64-hex-pbkdf2-device-seal-1>",
      "macHashHex": "<64-hex-pbkdf2-mac-1>",
      "addedAtEpochMs": 1767225600000,
      "revoked": false
    },
    {
      "deviceId": "mobile-secondary",
      "label": "Secondary Android",
      "osFamily": "android",
      "clientSpkiSha256Hex": "<64-hex-client-leaf-spki-sha256>",
      "deviceSealHashHex": "<64-hex-pbkdf2-device-seal-2>",
      "macHashHex": "<64-hex-pbkdf2-mac-2>",
      "addedAtEpochMs": 1767225600000,
      "revoked": false
    }
  ]
}
```

Set `CHAOSTERM_WORKSTATION_NICKNAME=<workstation-label>` (and optional `CHAOSTERM_ENABLE_ADB_HOST_DISCOVERY=1` for USB-tethered Android hosts) in the daemon service environment so every connected client sees the workstation and all paired mobile peers with live online/offline status.

## 4. Building, Sealing & Verifying the Daemon ZIP and Signed APK

Run from a clean non-shallow worktree of `origin/main` with Java 17+, Maven, and Android SDK `API 35`:

```bash
# 1. Governance, neutrality & JVM TestNG suite (-Werror)
python3 scripts/ci_neutrality_gate.py
python3 scripts/ci_governance_gate.py --all
python3 scripts/retro_ledger.py verify
mvn -B -ntp clean package

# 2. Build & sign sealed CalVer Android APK (zero-Gradle, zero-AAR)
CHAOSTERM_SIGNING_CONFIG="$HOME/.config/chaos-terminal/.chaosterm-secrets/android-release-signing.json" \
  bash android-app/build-apk.sh --release
python3 scripts/verify_sealed_release.py

# 3. Verify APK signature v2/v3, strip .idsig, and emit SHA256SUMS.txt
apksigner verify --verbose --print-certs android-app/build/*.apk
rm -f android-app/build/*.idsig
sha256sum dist/* > dist/SHA256SUMS.txt && (cd dist && sha256sum -c SHA256SUMS.txt)
```

## 5. Zero-Downtime Workstation Daemon Upgrade (`tmux`-Preserving)

Ensure the user service sets `KillMode=process`, copy the new `chaos-terminal-daemon.jar` into the daemon binary directory, restart the service, and verify live mesh health without dropping active `tmux` sessions:

```bash
systemctl --user restart chaos-terminal.service
java -jar chaos-server/target/chaos-terminal-daemon.jar --status-json
tmux list-sessions
```
