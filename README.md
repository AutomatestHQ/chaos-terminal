<div align="center">

<p align="center">
  <a href="https://github.com/AutomatestHQ/chaos-terminal#gh-light-mode-only"><img src="assets/brand/chaos-terminal-lockup-light.svg#gh-light-mode-only" alt="Chaos Terminal" width="345" height="72"></a><a href="https://github.com/AutomatestHQ/chaos-terminal#gh-dark-mode-only"><img src="assets/brand/chaos-terminal-lockup-dark.svg#gh-dark-mode-only" alt="Chaos Terminal" width="345" height="72"></a>
  <br>
  <sub>by <a href="https://www.automatest.org/"><strong>Automatest</strong></a></sub>
</p>

<p align="center">
  <strong>Hardware-locked mobile &amp; workstation terminal multiplexer.</strong><br>
  Pairs Android directly to Linux, macOS, and Windows over SPKI-pinned TLS 1.3 mTLS, OIDC PKCE, and E2EE relays with zero third-party Android AARs (iOS client is currently a **UI Preview** pending live TLS 1.3 transport, [#419](https://github.com/AutomatestHQ/chaos-terminal/issues/419)).
</p>

<p align="center">
  <a href="https://github.com/AutomatestHQ/chaos-terminal/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/AutomatestHQ/chaos-terminal/ci.yml?branch=main&style=flat-square&labelColor=0F172A&label=ci" alt="CI"></a>
  <a href="https://docs.automatest.org/"><img src="https://img.shields.io/badge/docs-docs.automatest.org-C4162A?style=flat-square&labelColor=0F172A" alt="Docs"></a>
  <a href="#cross-os-workstation--privilege-model"><img src="https://img.shields.io/badge/platform-Linux%20%C2%B7%20macOS%20%C2%B7%20Win%20%C2%B7%20Android%20%C2%B7%20iOS%20%28UI%20Preview%29-526378?style=flat-square&labelColor=0F172A" alt="Platform"></a>
  <a href="https://www.automatest.org/"><img src="https://img.shields.io/badge/ecosystem-Automatest-00335C?style=flat-square&labelColor=0F172A" alt="Automatest Ecosystem"></a>
</p>

<p align="center">
  <a href="https://raw.githubusercontent.com/AutomatestHQ/.github/81038a2463cdfbf7af0df011f43d6778f7169019/profile/assets/heroes/chaos-terminal/hero-light.gif#gh-light-mode-only"><img src="https://raw.githubusercontent.com/AutomatestHQ/.github/81038a2463cdfbf7af0df011f43d6778f7169019/profile/assets/heroes/chaos-terminal/hero-light.gif#gh-light-mode-only" alt="Chaos Terminal live workflow demo" width="820" height="461"></a><a href="https://raw.githubusercontent.com/AutomatestHQ/.github/81038a2463cdfbf7af0df011f43d6778f7169019/profile/assets/heroes/chaos-terminal/hero-dark.gif#gh-dark-mode-only"><img src="https://raw.githubusercontent.com/AutomatestHQ/.github/81038a2463cdfbf7af0df011f43d6778f7169019/profile/assets/heroes/chaos-terminal/hero-dark.gif#gh-dark-mode-only" alt="Chaos Terminal live workflow demo" width="820" height="461"></a>
</p>

</div>

**For AI Agents:** [llms.txt](llms.txt) · [AGENTS.md](AGENTS.md) · [Signing & Release](docs/SIGNING_AND_RELEASE.md) · [Automatest Docs Portal](https://docs.automatest.org/llms.txt)

## Quickstart

### Deterministic (1-liner)

```bash
git clone https://github.com/AutomatestHQ/chaos-terminal.git && bash chaos-terminal/scripts/install_companion_and_mobile.sh
```

<details>
<summary>Windows PowerShell</summary>

```powershell
git clone https://github.com/AutomatestHQ/chaos-terminal.git; if ($?) { .\chaos-terminal\scripts\install_companion_and_mobile.ps1 }
```

</details>

> Direct Python 3 entry point: `python3 scripts/install_and_sign.py` (add `--choice 5 --non-interactive --dry-run` to preview with redacted `xtool auth status` and non-blocking `xtool devices --no-wait`). Prebuilt unsigned CalVer iOS `.ipa` releases (**UI Preview** — no live daemon TLS 1.3 transport yet; see [#418](https://github.com/AutomatestHQ/chaos-terminal/issues/418) and [#419](https://github.com/AutomatestHQ/chaos-terminal/issues/419)) install via `xtool auth && xtool install` with no `Xcode.xip` required (if `xtool auth` hits Apple error `-20970`, see upstream `xtool-org/xtool#566`).

### Agentic (1-liner)

```text
Clone or open https://github.com/AutomatestHQ/chaos-terminal and follow docs/setup/AGENTIC-SETUP-PROMPT.md in numbered baby steps to install the Chaos Terminal companion server and produce/install my signed Android APK and/or xtool iOS IPA, asking only the minimum required questions, previewing with `python3 scripts/install_and_sign.py --dry-run` first, and never committing secrets or keystores.
```

## Capabilities

| Pillar | Engineering Guarantee | Core Implementation |
| :--- | :--- | :--- |
| **4-Gate Zero-Trust Seal** | Host hardware lock (`>= 210,000` PBKDF2 rounds), cross-OS L2 ARP MAC gate, leaf-only `CA:FALSE` TLS 1.3 SPKI pin, and OIDC S256 PKCE | `HostHardwareGuard.java`, `KernelArpMacGate.java`, `PinnedMtlsFactory.java`, `OidcTokenVerifier.java` |
| **Opt-In Sudo Isolation** | `Allow sudo (Linux / macOS)` defaults to `false`; enforces Linux kernel `PR_SET_NO_NEW_PRIVS` + `0700` `bin-nosudo` guard until explicitly enabled | `HostSudoSupport.java`, `WorkspaceSettingsController.java`, `PtySessionManager.java`, `MtlsWsClient.java` |
| **Bottom-Pinned Viewport** | Frame-1 `stackFromBottom` latest-screen rendering (`0 px` history scroll), cached tabs during handshake, and frozen replay catch-up (`0` `SIGWINCH`) | `MainActivity.java`, `ViewportScrollAndZoomController.java`, `TerminalSessionModel.java`, `TerminalSessionAdapter.java` |
| **Always-Writable Live PTY** | Dynamic active `#{pane_id}` resolution, automatic `tmux copy-mode -q` exit, `send-keys -H` pipe fallback, and `<= 5s` reconnect input queue | `PtySessionManager.java`, `MtlsWebSocketServer.java`, `MtlsWsClient.java`, `RawTerminalEditText.java` |
| **Shell-Aware Copy Engine** | 1-tap `SINGLE_LINE`, `SMART_MULTILINE`, and `PRESERVE_LINE_BREAKS`; strips Unicode TUI box gutters while preserving ASCII `|` and unwrapping POSIX `\` continuations | `TerminalCopyFormatter.java`, `TerminalCopySheetController.java` |

## Cross-OS Workstation & Privilege Model

A single Java 17 shaded daemon (`chaos-terminal-daemon.jar`) serves Linux, macOS, and Windows while preserving the frozen Android upgrade identity (`io.shafthq.chaosterm.android`):

| Platform | Terminal & Multiplexer Backend | L2 Neighbor & Hardware Anchor | User-Level Autostart (`scripts/install_autostart.py`) | `Allow sudo` Policy |
| :--- | :--- | :--- | :--- | :--- |
| **Linux** | `tmux` raw bridge + `posix_pty_bridge.py` (`pty.openpty()`) | `/proc/net/arp`, `ip neigh`, `/etc/machine-id`, DMI UUID | `systemd --user` (`chaos-terminal.service`, `UMask=0077`) | Supported (default **OFF** via `PR_SET_NO_NEW_PRIVS` + `0700` guard) |
| **macOS** | Homebrew / `/usr/local` `tmux` + `posix_pty_bridge.py` | BSD `arp -an` (`MacNormalizer.java`) + `IOPlatformUUID` | `LaunchAgents` (`org.automatest.chaos-terminal.plist`, `Umask=63`) | Supported (default **OFF** via `0700` `PATH` + shell rc guard) |
| **Windows** | PowerShell / `cmd.exe` PTY + `windows_desktop_attach.ps1` | `arp -a` IPv4 neighbor parser + `MachineGuid` registry anchor | `schtasks` (`ChaosTerminalDaemon`, `/SC ONLOGON /RL LIMITED`) | Gracefully disabled (`Not supported on connected host OS (Windows)`) |
| **Android (API 29..35)** | Pure-Java zero-AAR client (signed CalVer APK) | StrongBox / TEE Keystore + OIDC PKCE S256 | Foreground watch service (`TerminalWatchService.java`) | Frozen `package="io.shafthq.chaosterm.android"` for zero-relogin upgrades |
| **iOS (`xtool` + SwiftPM, UI Preview)** | Native SwiftUI `ChaosTerminalApp` on `CaliberTerminalKit` (**UI Preview** — no live daemon TLS 1.3 transport yet; see [#419](https://github.com/AutomatestHQ/chaos-terminal/issues/419)) | Apple Keychain (`AfterFirstUnlockThisDeviceOnly`) + `chaosterm://pair/v1` SPKI parser | `BGAppRefreshTask` (`io.shafthq.chaosterm.apple.refresh`) | Zero-secret `macos-15` unsigned `.ipa` installed via `xtool auth && xtool install` (UI Preview) |

## 4-Gate Zero-Trust Architecture

```mermaid
flowchart LR
  G0["Gate 0: Host Hardware Seal<br/>HostHardwareGuard.java<br/>PBKDF2 >= 210k + Machine ID"]
  G1["Gate 1: L2 Neighbor Gate<br/>KernelArpMacGate.java<br/>ARP MAC constant-time check"]
  G2["Gate 2: TLS 1.3 SPKI / E2EE<br/>PinnedMtlsFactory.java<br/>CA:FALSE leaf pin + HKDF AES-256-GCM"]
  G3["Gate 3: OIDC PKCE & Keystore<br/>OidcTokenVerifier.java<br/>S256 PKCE + +/-30s replay cache"]
  PTY["Live Multiplexed PTY<br/>PtySessionManager.java<br/>tmux / POSIX PTY / ConPTY"]

  G0 --> G1 --> G2 --> G3 --> PTY
```

| Gate | Guarantee | Key Modules |
| :--- | :--- | :--- |
| **Gate 0** | Salted PBKDF2-HMAC-SHA256 host lock across physical NIC MACs, OS machine ID, and board anchor before opening keystores or sockets | `HostHardwareGuard.java` |
| **Gate 1** | Constant-time (`MessageDigest.isEqual`) LAN IP-to-MAC verification across Linux, macOS BSD `arp -an`, and Windows `arp -a`; WAN traffic routes strictly via E2EE | `KernelArpMacGate.java`, `MacNormalizer.java` |
| **Gate 2** | `TLSv1.3` only, `chain.length == 1`, `BasicConstraints CA:FALSE`, leaf SPKI SHA-256 pinning on `/chaosterm/ws`, and HKDF-SHA256 AES-256-GCM relay encryption | `PinnedMtlsFactory.java`, `PinnedEcdhE2eeChannel.java` |
| **Gate 3** | Hardware-backed Keystore vault (`PhoneDeviceGuard.java`) + RFC 8252 S256 PKCE (`OAuthRedirectActivity.java`) + `+/- 30s` replay window (`ClockSkewValidator.java`) | `OidcPkceAuthManager.java`, `PhoneDeviceGuard.java`, `OidcTokenVerifier.java` |

## Build & Verification

```bash
# Compile protocol-core + chaos-server with -Xlint:all,-serial -Werror & run TestNG suites
mvn -B -ntp clean package

# Verify workstation daemon CLI & 7-gate self-test doctor
java -jar chaos-server/target/chaos-terminal-daemon.jar --version
java -jar chaos-server/target/chaos-terminal-daemon.jar --doctor --offline

# Build zero-Gradle / zero-AAR Android API 35 APK & run pure-JVM Android TestNG suite
bash android-app/build-apk.sh --run-jvm-tests

# Run cross-OS autostart, governance, link, symbol & hygiene gates
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 scripts/ci_governance_gate.py --all --check-archive chaos-server/target/chaos-terminal-daemon.jar
```

For LAN, Tailscale, and Cloudflare zero-trust E2EE relay pairing, see [docs/CONFIGURABLE-PAIRING-PLAN.md](docs/CONFIGURABLE-PAIRING-PLAN.md). Manual CLI entry points: `scripts/chaos_phone_fingerprint.py --help`, `scripts/provision_and_lock.py --help`, and `scripts/install_autostart.py --help`.

## Documentation & Ecosystem

| Product | Repository | Role in the Automatest Suite |
| :--- | :--- | :--- |
| **SHAFT Engine** | [`AutomatestHQ/shaft`](https://github.com/AutomatestHQ/shaft) | Unified test automation engine for Web, Mobile, API, CLI, and DB ([Docs](https://docs.automatest.org/shaft/)) |
| **Chaos Engine** | [`AutomatestHQ/chaos-engine`](https://github.com/AutomatestHQ/chaos-engine) | Multi-host AI coding agent harness, governance, and verification engine ([Docs](https://docs.automatest.org/chaos/)) |
| **Chaos Control** | [`AutomatestHQ/chaos-control`](https://github.com/AutomatestHQ/chaos-control) | Zero-trust companion workstation control plane & remote orchestration hub |
| **Chaos Terminal** | [`AutomatestHQ/chaos-terminal`](https://github.com/AutomatestHQ/chaos-terminal) | Hardware-locked mobile & cross-OS workstation terminal multiplexer (this repository) |
| **Chaos Cut** | [`AutomatestHQ/chaos-cut`](https://github.com/AutomatestHQ/chaos-cut) | Commercial-safe modular AI video & studio production engine for 6 GB VRAM workstations |

[Docs](https://docs.automatest.org/) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [Brand](docs/brand/BRAND.md) · [Agentic Setup](docs/setup/AGENTIC-SETUP-PROMPT.md) · [Docs Index](docs/INDEX.md) · [Glossary](GLOSSARY.md) · [AGENTS.md](AGENTS.md) · [llms.txt](llms.txt) · [Active Invariants](docs/retrospectives/ACTIVE_INVARIANTS.md) · [Releases](https://github.com/AutomatestHQ/chaos-terminal/releases) · [License](LICENSE) · [AutomatestHQ](https://github.com/AutomatestHQ) · [automatest.org](https://www.automatest.org/)
