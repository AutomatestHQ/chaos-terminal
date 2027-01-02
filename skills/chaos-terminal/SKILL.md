---
name: chaos-terminal
description: Operate ChaosTerminal mTLS 1.3 daemon and SPKI pairing. Probe --status-json health and pair devices via QR. Do not use for unpinned SSH or generic shell tools.
metadata:
  author: AutomatestHQ
  tags: [terminal, mtls, spki, mobile-hud, tmux]
---

# ChaosTerminal

Zero-trust mobile/workstation terminal companion (`io.shafthq.chaosterm.*`, `versionCode=31`).

## Probe

```bash
java -jar chaos-server/target/chaos-terminal-daemon.jar --status-json
java -jar chaos-server/target/chaos-terminal-daemon.jar --doctor --offline --json
java -jar chaos-server/target/chaos-terminal-daemon.jar --pair-uri
```

`--status-json` reports version, mTLS listener health, pinned client SPKI count, and tmux readiness with zero cert/token material. The listener probe uses the effective port after file/env/CLI precedence. `tmuxReady` follows actual tmux availability.

## Pairing

Single-QR URI: `chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64hex>[&nextServerSpki=<64hex>][&host=<host>][&port=<port>]`. Dual-pin rotation keeps the existing Android profile when the current pin matches either slot. `--pair-uri` emits `nextServerSpki` when a rotation pin exists, plus a phone-reachable LAN host and listen port. Wildcard binds use the default-route IPv4 and skip Docker and other ignored interfaces. Tunnel-only mode refuses `--pair-uri` because the direct listener is loopback-only. Android intake does not persist wildcard or loopback LAN hosts. Android scan, paste, and `chaosterm://pair/v1` VIEW intake go through `SingleQrPairingIntake`. TLSv1.3 SPKI pinning and `>=210000` PBKDF2 rounds stay frozen. Tracked `AndroidManifest.xml` increments `versionCode=31` monotonically per release and declares the pairing VIEW filter; OAuth overlays stay staged at build time.

## Validation

Run `java -jar chaos-server/target/chaos-terminal-daemon.jar --status-json` to verify listener health, pinned SPKI slot count, and `tmuxReady` deterministically without printing certificates, keys, or tokens. Confirm the exit code is `0` and parse the JSON fields strictly against the expected active daemon port before pairing or rotation.
