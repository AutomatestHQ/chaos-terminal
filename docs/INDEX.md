# ChaosTerminal Docs Index

## Core & ADRs
- [AGENTS](../AGENTS.md), [ARCH](../ARCHITECTURE.md), [README](../README.md), [SECURITY](../SECURITY.md), [GLOSSARY](../GLOSSARY.md), [llms](../llms.txt)
- [Setup](setup/AGENTIC-SETUP-PROMPT.md), [Signing](SIGNING_AND_RELEASE.md), [Pairing](CONFIGURABLE-PAIRING-PLAN.md), [SKILL](../skills/chaos-terminal/SKILL.md)
- [ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md), [ADR-002](ADR-002-oidc-pkce-native-auth.md), [ADR-003](ADR-003-posix-pty-and-tmux-live-multiplexer.md), [ADR-MOB-004/005](ADR-MOBILE-PORTRAIT-CURSOR-AND-VIEWPORT.md)

## Governance
- [facts](governance/canonical-facts.json), [budget](governance/always-loaded-budget.json), [codeql](governance/codeql-suppressions.json)
- [invariants](retrospectives/ACTIVE_INVARIANTS.md), [ledger](retrospectives/ledger.jsonl)

## Scripts & CI
- Setup: [fingerprint](../scripts/chaos_phone_fingerprint.py), [provision](../scripts/provision_and_lock.py),
  [autostart](../scripts/install_autostart.py), [autostart.sh](../scripts/install-chaos-autostart.sh),
  [hook.sh](../scripts/desktop-terminal-hook.sh)
- Gates: [gov](../scripts/ci_governance_gate.py), [t_gov](../scripts/test_ci_governance_gate.py),
  [retro](../scripts/retro_ledger.py), [t_retro](../scripts/test_retro_ledger.py),
  [verify](../scripts/verify_sealed_release.py), [t_verify](../scripts/test_verify_sealed_release.py)
- Tests: [t_prov](../scripts/test_provisioning_parity.py), [t_auto](../scripts/test_install_autostart.py),
  [t_bridge](../scripts/test_bridge_safety.py), [mvn](../scripts/mvn_retry.sh),
  [t_mvn](../scripts/test_mvn_retry.py), [metrics](../scripts/publish_surefire_metrics.py)
- CI: [ci](../.github/workflows/ci.yml), [audit](../.github/workflows/security-audit.yml),
  [release](../.github/workflows/release.yml)

## Brand
- [BRAND](brand/BRAND.md), [manifest](brand/brand-manifest.json), [play-512](brand/play-store-512.png),
  [lockup-d](brand/lockup-dark.svg), [lockup-l](brand/lockup-light.svg),
  [symbol](brand/symbol-primary.svg), [symbol-d](brand/symbol-dark.svg),
  [symbol-l](brand/symbol-light.svg), [favicon](brand/favicon.svg),
  [favicon-d](brand/favicon-dark.svg)
- Media: [heroes](../README.md), [android-gif](media/android-demo.gif),
  [android-png](media/android-preview.png), [ios-gif](media/ios-demo.gif) (UI Preview), [ios-png](media/ios-preview.png) (UI Preview),
  [arch-svg](assets/chaos-terminal-architecture.svg), [hero-svg](assets/chaos-terminal-hero.svg)
