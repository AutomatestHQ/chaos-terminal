<div align="center">

<img src="docs/assets/chaos-terminal-hero.svg" alt="Chaos Terminal — Quantum Mandate Hero" width="100%" />

# Chaos Terminal

**Hardware-Locked, TLS 1.3 SPKI-Pinned mTLS + Google OIDC Mobile & Workstation Terminal Multiplexer**

[![CI & Crypto Parity](https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/ci.yml/badge.svg)](https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/ci.yml)
[![Security Audit & CodeQL](https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/security-audit.yml/badge.svg)](https://github.com/ShaftHQ/chaos-pocket-terminal/actions/workflows/security-audit.yml)
[![Java 17](https://img.shields.io/badge/Java-17%20(-Werror)-2F7DFF?style=flat-square)](#build--verification)
[![Android API 29..35](https://img.shields.io/badge/Android-API%2029..35%20(Zero--AAR)-61D4FF?style=flat-square)](#build--verification)
[![Quantum Mandate](https://img.shields.io/badge/Theme-Quantum%20Mandate-FF3B4D?style=flat-square)](#architecture--4-gate-zero-trust-model)

[Hero Visual](docs/assets/chaos-terminal-hero.svg) · [Architecture](ARCHITECTURE.md) · [Security Model](SECURITY.md) · [Agentic Setup](docs/setup/AGENTIC-SETUP-PROMPT.md) · [Docs Index](docs/INDEX.md)

</div>

---

## Why Chaos Terminal

**Chaos Terminal** pairs an Android device directly to a developer workstation over **SPKI-pinned TLS 1.3 mutual TLS** on local Wi-Fi and **pinned ECDH P-256 + AES-256-GCM end-to-end encryption** over untrusted WAN relays—with zero third-party Android AAR dependencies, zero cloud account databases, and live 60 Hz `tmux` / POSIX PTY / Windows ConPTY multiplexing.

| Capability Pillar | Engineering Guarantee | Core Implementation |
| :--- | :--- | :--- |
| **4-Gate Zero-Trust Seal** | Host hardware lock (`>= 210,000` PBKDF2 rounds), L2 ARP MAC gate, leaf-only `CA:FALSE` TLS 1.3 SPKI pin, and Google OIDC S256 PKCE | `HostHardwareGuard.java`, `KernelArpMacGate.java`, `PinnedMtlsFactory.java`, `GoogleOidcVerifier.java` |
| **Instant Bottom-Pinned Viewport** | Frame-1 `stackFromBottom` latest-screen rendering (`0 px` history scroll), readable cached tabs during handshake, frozen replay catch-up + top-right sync pill (`0` `SIGWINCH`) | `MainActivity.java`, `ViewportScrollAndZoomController.java`, `TerminalSessionModel.java`, `TerminalSessionAdapter.java` |
| **Always-Writable Live Sessions** | Dynamic active `#{pane_id}` resolution (supports `base-index 1` & multi-pane splits), automatic `tmux copy-mode -q` exit, `send-keys -H` pipe fallback, pre-attach `SESSION_INPUT` auto-subscribe, and `<= 5s` mobile reconnect input queue | `PtySessionManager.java`, `MtlsWebSocketServer.java`, `MtlsWsClient.java`, `RawTerminalEditText.java` |
| **Shell-Aware Copy Engine** | 1-tap **Copy without line breaks** (`SINGLE_LINE`), `SMART_MULTILINE`, and `PRESERVE_LINE_BREAKS`; strips Unicode TUI box gutters while preserving ASCII `|`, unwraps POSIX `\` continuations, and collapses wrapped quote padding seams | `TerminalCopyFormatter.java`, `TerminalCopySheetController.java` |

---

## Architecture & 4-Gate Zero-Trust Model

![Chaos Terminal 4-Gate Architecture](docs/assets/chaos-terminal-architecture.svg)

1. **Gate 0 — Workstation Hardware Seal (`HostHardwareGuard.java`)**: Verifies salted PBKDF2-HMAC-SHA256 host identity across physical NIC MACs, machine ID, and board/product anchor before opening keystores or sockets.
2. **Gate 1 — Layer-2 Neighbor Binding (`KernelArpMacGate.java`)**: Verifies LAN client IP-to-MAC neighbor table state in constant time (`MessageDigest.isEqual`) while routing WAN relay traffic strictly through end-to-end encrypted channels.
3. **Gate 2 — TLS 1.3 Leaf SPKI Pinning & Relay E2EE (`PinnedMtlsFactory.java`, `PinnedEcdhE2eeChannel.java`)**: Enforces `TLSv1.3` only, `chain.length == 1`, `BasicConstraints CA:FALSE`, mutual leaf SPKI SHA-256 pinning on `/chaosterm/ws`, and HKDF-SHA256 AES-256-GCM over internet relays.
4. **Gate 3 — Google OIDC PKCE & Hardware Keystore (`GooglePkceAuthManager.java`, `PhoneDeviceGuard.java`, `GoogleOidcVerifier.java`)**: Hardware-backed Android Keystore vault + RFC 8252 S256 PKCE (`com.googleusercontent.apps.<prefix>:/oauth2redirect` manifest overlay in `OAuthRedirectActivity.java`) + `+/- 30s` `ClockSkewValidator.java` replay cache.

---

## One-Line Agentic Setup Prompt

Point your local coding agent at [docs/setup/AGENTIC-SETUP-PROMPT.md](docs/setup/AGENTIC-SETUP-PROMPT.md) to probe hardware hashes, generate `CA:FALSE` mutual TLS PKCS#12 identities, seal `chaosterm-lock.properties` (`0600`), build the signed APK + shaded workstation daemon JAR, and configure autostart without committing a single secret.

## Manual Pairing & Setup

```bash
# 1. Capture workstation + Android enrollment fingerprints (zero plaintext PII persisted)
python3 scripts/chaos_phone_fingerprint.py --help

# 2. Provision mutual TLS 1.3 PKCS#12 keystores and seal local 0600 lock configuration
python3 scripts/provision_and_lock.py --help

# 3. Install cross-OS user-session autostart (systemd --user / LaunchAgent / Task Scheduler)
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

# Run mechanical governance, L0/L1 context budget, ledger, link, symbol & salted-hash hygiene gates
python3 scripts/test_retro_ledger.py
python3 scripts/test_ci_governance_gate.py
python3 scripts/test_provisioning_parity.py
python3 scripts/ci_governance_gate.py --all --check-archive chaos-server/target/chaos-terminal-daemon.jar
```

---

## Documentation & Governance Map

- **[AGENTS.md](AGENTS.md)** — Canonical L0 agent contract (synchronized across 10 AI coding hosts).
- **[docs/INDEX.md](docs/INDEX.md)** & **[llms.txt](llms.txt)** — L1 progressive discovery hub, brand assets, and ADRs.
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Module topology, wire framing (`WsEnvelope.java`), VT100 engine (`AnsiTerminalBuffer.java`), and PTY bridges.
- **[SECURITY.md](SECURITY.md)** — Cryptographic threat model, CWE mitigations, and archive purity invariants.
- **[GLOSSARY.md](GLOSSARY.md)** — Canonical domain and protocol terminology.
- **[docs/retrospectives/ACTIVE_INVARIANTS.md](docs/retrospectives/ACTIVE_INVARIANTS.md)** — Active P0/P1/P2 engineering invariants rendered from `docs/retrospectives/ledger.jsonl`.
