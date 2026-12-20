---
name: chaos-terminal
description: "Operate ChaosTerminal mTLS 1.3 companion daemon, --status-json mesh probe, and Single-QR SPKI pairing."
---

# ChaosTerminal

Zero-trust mobile/workstation terminal companion (`io.shafthq.chaosterm.*`, `versionCode=27`).

## Probe

```bash
java -jar chaos-server/target/chaos-terminal-daemon.jar --status-json
java -jar chaos-server/target/chaos-terminal-daemon.jar --doctor --offline --json
```

`--status-json` reports version, mTLS listener health, pinned client SPKI count, and tmux readiness with zero cert/token material.

## Pairing

Single-QR URI: `chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64hex>[&nextServerSpki=<64hex>]`. Dual-pin rotation keeps the existing Android profile when the current pin matches either slot. TLSv1.3 SPKI pinning and `>=210000` PBKDF2 rounds stay frozen. Never mutate tracked `AndroidManifest.xml`.
