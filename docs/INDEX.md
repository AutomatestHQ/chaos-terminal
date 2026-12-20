# ChaosTerminal Docs Index

L1 hub ([AGENTS.md](../AGENTS.md) = L0)

## Core & ADRs

- [AGENTS.md](../AGENTS.md)
- [ARCHITECTURE.md](../ARCHITECTURE.md): Topology & 4-gate
- [README.md](../README.md)
- [SECURITY.md](../SECURITY.md): STRIDE, CWE, CodeQL
- [GLOSSARY.md](../GLOSSARY.md)
- [llms.txt](../llms.txt)
- [AGENTIC-SETUP-PROMPT.md](setup/AGENTIC-SETUP-PROMPT.md)
- [ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md): Seal, MAC, mTLS, E2EE
- [ADR-002](ADR-002-google-oidc-pkce-native-auth.md): OIDC PKCE
- [ADR-003](ADR-003-posix-pty-and-tmux-live-multiplexer.md): PTY & `tmux`
- [CONFIGURABLE-PAIRING-PLAN.md](CONFIGURABLE-PAIRING-PLAN.md)

## Governance

- [canonical-facts.json](governance/canonical-facts.json)
- [always-loaded-budget.json](governance/always-loaded-budget.json)
- [codeql-suppressions.json](governance/codeql-suppressions.json)
- [ACTIVE_INVARIANTS.md](retrospectives/ACTIVE_INVARIANTS.md)
- [ledger.jsonl](retrospectives/ledger.jsonl)

## Scripts & CI

- Setup: [chaos_phone_fingerprint.py](../scripts/chaos_phone_fingerprint.py),
[provision_and_lock.py](../scripts/provision_and_lock.py),
[install_autostart.py](../scripts/install_autostart.py),
[install-chaos-autostart.sh](../scripts/install-chaos-autostart.sh),
[desktop-terminal-hook.sh](../scripts/desktop-terminal-hook.sh)
- Tests & Gates: [test_provisioning_parity.py](../scripts/test_provisioning_parity.py),
[test_install_autostart.py](../scripts/test_install_autostart.py),
[test_bridge_safety.py](../scripts/test_bridge_safety.py),
[ci_governance_gate.py](../scripts/ci_governance_gate.py),
[test_ci_governance_gate.py](../scripts/test_ci_governance_gate.py),
[retro_ledger.py](../scripts/retro_ledger.py),
[test_retro_ledger.py](../scripts/test_retro_ledger.py),
[verify_sealed_release.py](../scripts/verify_sealed_release.py),
[test_verify_sealed_release.py](../scripts/test_verify_sealed_release.py),
[mvn_retry.sh](../scripts/mvn_retry.sh),
[test_mvn_retry.py](../scripts/test_mvn_retry.py),
[publish_surefire_metrics.py](../scripts/publish_surefire_metrics.py)
- CI: [ci.yml](../.github/workflows/ci.yml),
[security-audit.yml](../.github/workflows/security-audit.yml),
[release.yml](../.github/workflows/release.yml)

## Brand

- [lockup-dark.svg](brand/lockup-dark.svg), [lockup-light.svg](brand/lockup-light.svg),
[symbol-primary.svg](brand/symbol-primary.svg), [symbol-dark.svg](brand/symbol-dark.svg),
[symbol-light.svg](brand/symbol-light.svg), [favicon.svg](brand/favicon.svg),
[favicon-dark.svg](brand/favicon-dark.svg)
