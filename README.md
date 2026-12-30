<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/chaos-terminal-lockup-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/brand/chaos-terminal-lockup-light.svg" />
  <img src="assets/brand/chaos-terminal-lockup-light.svg" alt="Chaos Terminal — Caliber Design System v2.0 Lockup" width="680" />
</picture>

<img src="docs/assets/chaos-terminal-hero.svg" alt="Chaos Terminal — Caliber Design System v2.0 Hero" width="100%" />

# Chaos Terminal

*by [Automatest](https://www.automatest.org/) ([GitHub @AutomatestHQ](https://github.com/AutomatestHQ) · [Docs Portal](https://docs.automatest.org/)) — Part of the Automatest Open-Source Engineering Suite alongside [SHAFT Engine](https://github.com/AutomatestHQ/shaft) ([Docs](https://docs.automatest.org/shaft/)), [Chaos Engine](https://github.com/AutomatestHQ/chaos-engine) ([Docs](https://docs.automatest.org/chaos/)), [Chaos Control](https://github.com/AutomatestHQ/chaos-control), and [Chaos Cut](https://github.com/AutomatestHQ/chaos-cut)*

**Hardware-Locked, TLS 1.3 SPKI-Pinned mTLS + OIDC Mobile & Cross-OS Workstation Terminal Multiplexer**

[![By Automatest](https://img.shields.io/badge/By-Automatest-0060A8?labelColor=00263F&style=flat-square)](https://www.automatest.org/)
[![Docs Portal](https://img.shields.io/badge/Docs-docs.automatest.org-0060A8?labelColor=00263F&style=flat-square)](https://docs.automatest.org/)
[![CI & Crypto Parity](https://github.com/AutomatestHQ/chaos-terminal/actions/workflows/ci.yml/badge.svg)](https://github.com/AutomatestHQ/chaos-terminal/actions/workflows/ci.yml)
[![Security Audit & CodeQL](https://github.com/AutomatestHQ/chaos-terminal/actions/workflows/security-audit.yml/badge.svg)](https://github.com/AutomatestHQ/chaos-terminal/actions/workflows/security-audit.yml)
[![Cross-OS](https://img.shields.io/badge/Host-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-22C55E?style=flat-square)](#cross-os-workstation--privilege-model)
[![Java 17](https://img.shields.io/badge/Java-17%20(-Werror)-2F7DFF?style=flat-square)](#build--verification)
[![Android API 29..35](https://img.shields.io/badge/Android-API%2029..35%20(Zero--AAR)-61D4FF?style=flat-square)](#build--verification)
[![Caliber v2.0](https://img.shields.io/badge/Brand-Caliber%20v2.0-C4162A?style=flat-square)](docs/brand/BRAND.md)

[Unified Docs Portal](https://docs.automatest.org/) · [Brand Identity](docs/brand/BRAND.md) · [Hero Visual](docs/assets/chaos-terminal-hero.svg) · [Architecture](ARCHITECTURE.md) · [Security Model](SECURITY.md) · [Agentic Setup](docs/setup/AGENTIC-SETUP-PROMPT.md) · [Docs Index](docs/INDEX.md)

</div>

---

## Live Mobile Demos (Android + iOS)

| Android (OnePlus 13) | iOS (iPhone Simulator · xtool) |
| :---: | :---: |
| ![Chaos Terminal Android Demo (OnePlus 13)](docs/media/android-demo.gif) | ![Chaos Terminal iOS Demo (iPhone Simulator · xtool)](docs/media/ios-demo.gif) |
| Pure-Java zero-AAR API 29..35 · Live PTY, Fn tray, copy & settings ([Preview PNG](docs/media/android-preview.png)) | Native SwiftUI `CaliberTerminalKit` · Zero-secret `macos-15` Simulator ([Preview PNG](docs/media/ios-preview.png)) |

---

## Quickstart: 1-Line Install & Agentic Setup

### 1. Single-Line Deterministic Command (Companion + Signed APK / iOS `xtool` IPA)

Run the interactive zero-dependency installer (`[1] Companion Server`, `[2] Signed Android APK`, `[3] Signed iOS IPA`, `[4] Companion + APK`, `[5] All`; supports `--non-interactive` & `--dry-run`):

**Linux / macOS / WSL2 (`bash`):**

```bash
git clone https://github.com/AutomatestHQ/chaos-terminal.git && bash chaos-terminal/scripts/install_companion_and_mobile.sh
```

**Windows (`PowerShell`):**

```powershell
git clone https://github.com/AutomatestHQ/chaos-terminal.git; if ($?) { .\chaos-terminal\scripts\install_companion_and_mobile.ps1 }
```

> **Direct Python 3 entry point (Linux / macOS / Windows):** `python3 scripts/install_and_sign.py` (or `--choice 5 --non-interactive --dry-run` to preview the exact plan with redacted `xtool auth status` and non-blocking `xtool devices --no-wait`). Prebuilt unsigned CalVer iOS `.ipa` releases install via `xtool auth && xtool install` with **no `Xcode.xip` required**.

### 2. Single-Line Baby-Steps Agentic Prompt

Paste this single line into your local AI coding agent (see full runbook in [docs/setup/AGENTIC-SETUP-PROMPT.md](docs/setup/AGENTIC-SETUP-PROMPT.md)):

```text
Clone or open https://github.com/AutomatestHQ/chaos-terminal and follow docs/setup/AGENTIC-SETUP-PROMPT.md in numbered baby steps to install the Chaos Terminal companion server and produce/install my signed Android APK and/or xtool iOS IPA, asking only the minimum required questions, previewing with `python3 scripts/install_and_sign.py --dry-run` first, and never committing secrets or keystores.
```

---

## Why Chaos Terminal

**Chaos Terminal** (`chaos-terminal`, by **[Automatest](https://www.automatest.org/)**) pairs an Android or iOS smartphone directly to a developer workstation across **Linux, macOS, and Windows** over **SPKI-pinned TLS 1.3 mutual TLS** on local Wi-Fi and **pinned ECDH P-256 + AES-256-GCM end-to-end encryption** over untrusted WAN relays—with zero third-party Android AAR dependencies, zero cloud account databases, opt-in privilege isolation, and live 60 Hz `tmux` / POSIX PTY / Windows ConPTY multiplexing.

| Capability Pillar | Engineering Guarantee | Core Implementation |
| :--- | :--- | :--- |
| **4-Gate Zero-Trust Seal** | Host hardware lock (`>= 210,000` PBKDF2 rounds), cross-OS L2 ARP MAC gate, leaf-only `CA:FALSE` TLS 1.3 SPKI pin, and OIDC S256 PKCE | `HostHardwareGuard.java`, `KernelArpMacGate.java`, `PinnedMtlsFactory.java`, `OidcTokenVerifier.java` |
| **Opt-In Sudo Isolation** | **`Allow sudo (Linux / macOS)`** is **disabled (`false`) by default**; enforces Linux kernel `PR_SET_NO_NEW_PRIVS` + `0700` `bin-nosudo` guard per session until explicitly enabled in Settings | `HostSudoSupport.java`, `WorkspaceSettingsController.java`, `PtySessionManager.java`, `MtlsWsClient.java` |
| **Instant Bottom-Pinned Viewport** | Frame-1 `stackFromBottom` latest-screen rendering (`0 px` history scroll), readable cached tabs during handshake, frozen replay catch-up + top-right sync pill (`0` `SIGWINCH`) | `MainActivity.java`, `ViewportScrollAndZoomController.java`, `TerminalSessionModel.java`, `TerminalSessionAdapter.java` |
| **Always-Writable Live Sessions** | Dynamic active `#{pane_id}` resolution (supports `base-index 1` & multi-pane splits), automatic `tmux copy-mode -q` exit, `send-keys -H` pipe fallback, pre-attach `SESSION_INPUT` auto-subscribe, and `<= 5s` mobile reconnect input queue | `PtySessionManager.java`, `MtlsWebSocketServer.java`, `MtlsWsClient.java`, `RawTerminalEditText.java` |
| **Shell-Aware Copy Engine** | 1-tap **Copy without line breaks** (`SINGLE_LINE`), `SMART_MULTILINE`, and `PRESERVE_LINE_BREAKS`; strips Unicode TUI box gutters while preserving ASCII `|`, unwraps POSIX `\` continuations, and collapses wrapped quote padding seams | `TerminalCopyFormatter.java`, `TerminalCopySheetController.java` |

---

## Cross-OS Workstation & Privilege Model

**Chaos Terminal** runs identically from a single Java 17 shaded daemon (`chaos-terminal-daemon.jar`) across all three desktop operating systems while preserving a frozen Android upgrade identity:

| Platform | Terminal & Multiplexer Backend | L2 Neighbor & Hardware Anchor | User-Level Login Autostart (`scripts/install_autostart.py`) | `Allow sudo` Settings Policy |
| :--- | :--- | :--- | :--- | :--- |
| **Linux** | `tmux` raw bridge + `posix_pty_bridge.py` (`pty.openpty()`) | `/proc/net/arp`, `ip neigh`, `/etc/machine-id`, DMI UUID | `systemd --user` (`chaos-terminal.service`, `KillMode=process`, `UMask=0077`) | **Supported** (default **OFF** via kernel `PR_SET_NO_NEW_PRIVS` + `0700` guard) |
| **macOS** | Homebrew / `/usr/local` `tmux` + `posix_pty_bridge.py` | BSD `arp -an` (`MacNormalizer.java` single-digit hex octets) + `IOPlatformUUID` | `LaunchAgents` (`org.automatest.chaos-terminal.plist`, `Umask=63`) | **Supported** (default **OFF** via `0700` `PATH` + shell rc guard) |
| **Windows** | PowerShell / `cmd.exe` PTY + `windows_desktop_attach.ps1` | `arp -a` IPv4 neighbor parser + `MachineGuid` registry anchor | `schtasks` (`ChaosTerminalDaemon`, `/SC ONLOGON /RL LIMITED`) | **Gracefully disabled** (`Not supported on connected host OS (Windows)`) |
| **Android (API 29..35)** | Pure-Java zero-AAR client (`chaos-terminal-vX.Y.Z-android-release-signed.apk`) | Hardware-backed StrongBox / TEE Keystore + OIDC PKCE S256 | Foreground watch service (`TerminalWatchService.java`) | Frozen `package="io.shafthq.chaosterm.android"` & RSA-4096 cert for **zero-relogin** in-place upgrades |
| **iOS (`xtool` + SwiftPM)** | Native SwiftUI `ChaosTerminalApp` on `CaliberTerminalKit` (`chaos-terminal-v<calver>-ios-unsigned.ipa`) | Apple Keychain (`AfterFirstUnlockThisDeviceOnly`) + Leaf SPKI TLS 1.3 | `BGAppRefreshTask` (`io.shafthq.chaosterm.apple.refresh`) | Zero-secret `macos-15` CI `.ipa` build; user installs via `xtool auth && xtool install` (no `Xcode.xip` needed) |

---

## Architecture & 4-Gate Zero-Trust Model

![Chaos Terminal 4-Gate Architecture](docs/assets/chaos-terminal-architecture.svg)

1. **Gate 0 — Workstation Hardware Seal (`HostHardwareGuard.java`)**: Verifies salted PBKDF2-HMAC-SHA256 host identity across physical NIC MACs, OS machine ID (`Linux` `/etc/machine-id`, `macOS` `IOPlatformUUID`, `Windows` `MachineGuid`), and board/product anchor before opening keystores or sockets.
2. **Gate 1 — Layer-2 Neighbor Binding (`KernelArpMacGate.java`, `MacNormalizer.java`)**: Verifies LAN client IP-to-MAC neighbor table state across Linux, macOS BSD `arp -an`, and Windows `arp -a` in constant time (`MessageDigest.isEqual`) while routing WAN relay traffic strictly through end-to-end encrypted channels.
3. **Gate 2 — TLS 1.3 Leaf SPKI Pinning & Relay E2EE (`PinnedMtlsFactory.java`, `PinnedEcdhE2eeChannel.java`)**: Enforces `TLSv1.3` only, `chain.length == 1`, `BasicConstraints CA:FALSE`, mutual leaf SPKI SHA-256 pinning on `/chaosterm/ws`, and HKDF-SHA256 AES-256-GCM over internet relays.
4. **Gate 3 — OIDC PKCE & Hardware Keystore (`OidcPkceAuthManager.java`, `PhoneDeviceGuard.java`, `OidcTokenVerifier.java`)**: Hardware-backed Android Keystore vault + RFC 8252 S256 PKCE (`<reverse-dns-client-scheme>:/oauth2redirect` manifest overlay in `OAuthRedirectActivity.java`) + `+/- 30s` `ClockSkewValidator.java` replay cache.

---

## One-Line Agentic Setup Prompt

Point your local coding agent at [docs/setup/AGENTIC-SETUP-PROMPT.md](docs/setup/AGENTIC-SETUP-PROMPT.md) to probe hardware hashes, generate `CA:FALSE` mutual TLS PKCS#12 identities, seal `chaosterm-lock.properties` (`0600`), build the signed APK + shaded workstation daemon JAR, and configure cross-OS autostart without committing a single secret.

## Manual Pairing & Setup

```bash
# 1. Capture workstation + Android enrollment fingerprints (zero plaintext PII persisted)
python3 scripts/chaos_phone_fingerprint.py --help

# 2. Provision mutual TLS 1.3 PKCS#12 keystores and seal local 0600 lock configuration
python3 scripts/provision_and_lock.py --help

# 3. Install cross-OS user-session autostart (systemd --user / LaunchAgent / Task Scheduler)
#    Stages daemon JAR to ~/chaos-terminal-bin/chaos-terminal-daemon.jar (%LOCALAPPDATA%\ChaosTerminal\bin\ on Windows)
#    while keeping 0600 configs/secrets in ~/.config/chaos-terminal/ (%APPDATA%\chaos-terminal\ on Windows).
bash scripts/install-chaos-autostart.sh --help
python3 scripts/install_autostart.py --help
```

See [docs/CONFIGURABLE-PAIRING-PLAN.md](docs/CONFIGURABLE-PAIRING-PLAN.md) for LAN, Tailscale, and Cloudflare zero-trust E2EE relay topologies.

---

## Build & Verification

```bash
# Compile protocol-core + chaos-server with -Xlint:all,-serial -Werror & run TestNG suites
mvn -B -ntp clean package

# Verify workstation daemon CLI & 7-gate self-test doctor
java -jar chaos-server/target/chaos-terminal-daemon.jar --version
java -jar chaos-server/target/chaos-terminal-daemon.jar --doctor --offline

# Build zero-Gradle / zero-AAR Android API 35 APK & run pure-JVM Android TestNG suite
bash android-app/build-apk.sh --run-jvm-tests

# Run cross-OS autostart, governance, L0/L1 context budget, ledger, link, symbol & hygiene gates
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 scripts/ci_governance_gate.py --all --check-archive chaos-server/target/chaos-terminal-daemon.jar
```

---

## Brand Unification & Frozen Upgrade Identity

Per the **Automatest** brand unification standard:
- **Canonical Product & Slug**: **Chaos Terminal** (`chaos-terminal`, *by [Automatest](https://www.automatest.org/)*).
- **Frozen Technical Identifiers**: Android `applicationId` (`io.shafthq.chaosterm.android`), Java packages (`io.shafthq.chaosterm.{core,server,android}`), Keystore master vault (`PhoneDeviceGuard.java`), and release signing certificate remain permanently frozen so existing paired smartphones upgrade in place without losing StrongBox keys or requiring OAuth relogin.

## Automatest Open-Source Suite

| Product | Repository | Role in the Automatest Ecosystem |
| :--- | :--- | :--- |
| **SHAFT Engine** | [`AutomatestHQ/shaft`](https://github.com/AutomatestHQ/shaft) | Unified test automation engine for Web, Mobile, API, CLI, and DB ([Docs](https://docs.automatest.org/shaft/)) |
| **Chaos Engine** | [`AutomatestHQ/chaos-engine`](https://github.com/AutomatestHQ/chaos-engine) | Multi-host AI coding agent harness, governance, and verification engine ([Docs](https://docs.automatest.org/chaos/)) |
| **Chaos Control** | [`AutomatestHQ/chaos-control`](https://github.com/AutomatestHQ/chaos-control) | Zero-trust companion workstation control plane & remote orchestration hub |
| **Chaos Terminal** | [`AutomatestHQ/chaos-terminal`](https://github.com/AutomatestHQ/chaos-terminal) | Hardware-locked mobile & cross-OS workstation terminal multiplexer (this repository) |
| **Chaos Cut** | [`AutomatestHQ/chaos-cut`](https://github.com/AutomatestHQ/chaos-cut) | Commercial-safe modular AI video & studio production engine for 6 GB VRAM workstations |

Unified documentation portal: [https://docs.automatest.org/](https://docs.automatest.org/)

## Documentation & Governance Map

- **[AGENTS.md](AGENTS.md)** — Canonical L0 agent contract (synchronized across 10 AI coding hosts).
- **[docs/INDEX.md](docs/INDEX.md)** & **[llms.txt](llms.txt)** — L1 progressive discovery hub, brand assets ([Caliber v2.0](docs/brand/BRAND.md), [manifest](docs/brand/brand-manifest.json), [Play Store 512px](docs/brand/play-store-512.png)), and ADRs.
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Module topology, wire framing (`WsEnvelope.java`), privilege guard (`HostSudoSupport.java`), VT100 engine (`AnsiTerminalBuffer.java`), and PTY bridges.
- **[SECURITY.md](SECURITY.md)** — Cryptographic threat model, opt-in sudo isolation, CWE mitigations, and archive purity invariants.
- **[GLOSSARY.md](GLOSSARY.md)** — Canonical domain and protocol terminology.
- **[docs/retrospectives/ACTIVE_INVARIANTS.md](docs/retrospectives/ACTIVE_INVARIANTS.md)** — Active P0/P1/P2 engineering invariants rendered from `docs/retrospectives/ledger.jsonl`.
