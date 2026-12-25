# ChaosTerminal — Canonical Agent Contract
<!-- GOVERNANCE-CONTRACT-SHA256: e83d8d2b299cf70a1edf0deb6d9db4772f5b4542241487a82281373800af3ed6 -->

Single L0 contract for all coding agents in **ChaosTerminal** (`chaos-terminal`, by Automatest).

## Identity & Naming Bridge

- **Product:** **ChaosTerminal** (*by Automatest*, slug `chaos-terminal`, `v4.3.5`).
- **Java Packages:** `io.shafthq.chaosterm.{core,server,android}`.
- **Maven Modules:** `protocol-core` + `chaos-server` (`chaos-terminal-daemon.jar`).
- **Android Module:** `android-app` (`package="io.shafthq.chaosterm.android"`
  frozen for zero-relogin Keystore & OAuth, monotonic `versionCode=31`, API `29..35`).

## Module & Entry-Point Map

| Path | Scope & Key Entry Points |
| :--- | :--- |
| `protocol-core/` | Java 17 crypto, codecs, VT100 (`AnsiTerminalBuffer`), `LockHashEngine`, `MacNormalizer`, `PinnedMtlsFactory`, `PinnedEcdhE2eeChannel`. |
| `chaos-server/` | Daemon (`ChaosDaemonMain`, `HostHardwareGuard`, `HostSudoSupport`, `KernelArpMacGate`, `GoogleOidcVerifier`, `MtlsWebSocketServer`, `PtySessionManager`). |
| `android-app/` | Android client (`MainActivity`, `WorkspaceSettingsController`, `TerminalWatchController`, `PhoneDeviceGuard`, `GooglePkceAuthManager`, `build-apk.sh`). |
| `scripts/` | Python 3.10+ stdlib provisioning, cross-OS `install_autostart.py`, parity tests, `retro_ledger.py`, and `desktop-terminal-hook.sh`. |
| `.github/workflows/` | 40-char SHA-pinned `ci.yml`, `security-audit.yml`, and `release.yml`. |
| [docs/INDEX.md](docs/INDEX.md) | L1 hub for ADRs, governance JSON schemas, setup prompt, retrospectives, and brand SVGs. |

## Canonical Commands

- **Build & JVM TestNG (`-Werror`):** `mvn -B -ntp clean package`
- **Android API 35 APK (`-Werror`, zero-Gradle/zero-AAR):** `bash android-app/build-apk.sh --run-jvm-tests`
- **Crypto & Provisioning Parity:** `python3 scripts/test_provisioning_parity.py`
- **Pre-Edit Invariant Lookup:** `python3 scripts/retro_ledger.py query --path <file>`
- **Full Governance Gate:**
  `python3 scripts/ci_governance_gate.py --all && python3 scripts/retro_ledger.py verify`

## Non-Negotiable Invariants

- **Zero-PII & Hardware Hygiene:** Zero personal phone/workstation brand or model
  names, serials, MACs, LAN IPs, `/home/<user>/` paths, usernames, real emails,
  or live forward/reverse-DNS Google OAuth Client IDs.
- **Zero Secrets & Immutable Manifest:** Never stage `.chaosterm-secrets/**`, `*.p12`,
  `*.pfx`, `*.jks`, `*.keystore`, `chaosterm-lock.properties`, `lock-bundle*.json`,
  `pairing.yaml`, or `devices.json`. Never mutate tracked `AndroidManifest.xml`.
- **Opt-In Sudo & Toolchain:** `Allow sudo` (`HostSudoSupport`, `pref_allow_sudo`) is
  `false` by default (`PR_SET_NO_NEW_PRIVS` + `0700` guard); Java 17 `-Xlint:all,-serial -Werror`,
  zero third-party Android AARs, Python 3.10+ stdlib-only scripts, 40-char SHA-pinned Actions.
- **Crypto & Process Safety:** `TLSv1.3` (`CA:FALSE`, `chain.length == 1`, leaf SPKI
  SHA-256 pinning) + `PinnedEcdhE2eeChannel` over relays, `>= 210,000` PBKDF2 rounds,
  constant-time `MessageDigest.isEqual` / `hmac.compare_digest` (`CWE-208`),
  fixed-argv subprocesses (`CWE-78`, zero `shell=True`), zero `argv` secrets (`CWE-214`).

## Progressive L1/L2 Routing & Retrospectives

- **Pre-edit check:** Run `python3 scripts/retro_ledger.py query --path <file>`
  and preserve existing `ADV*`, `PDCA-*`, and `RETRO-*` regression tags.
- **L1 Navigation:** [docs/INDEX.md](docs/INDEX.md), [ARCHITECTURE.md](ARCHITECTURE.md),
  and [docs/retrospectives/ACTIVE_INVARIANTS.md](docs/retrospectives/ACTIVE_INVARIANTS.md).
- **L2 Domain Specs:** [SECURITY.md](SECURITY.md), [GLOSSARY.md](GLOSSARY.md),
  [README.md](README.md), and [docs/setup/AGENTIC-SETUP-PROMPT.md](docs/setup/AGENTIC-SETUP-PROMPT.md).
