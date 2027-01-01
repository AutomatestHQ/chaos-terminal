# Agentic Workstation, Android APK & iOS `xtool` Setup Prompt

- **Parent Guide:** [../../README.md](../../README.md#agentic-1-liner) | **Documentation Index:** [../INDEX.md](../INDEX.md) | **Security Runbook:** [../../SECURITY.md](../../SECURITY.md)

Copy and paste the prompt below into your local AI coding agent (`agy`, Claude Code, Codex, CLI Agent, Grok CLI, OpenCode, GitHub Copilot CLI, Cursor, Cline, or Windsurf) on the target workstation to execute end-to-end interactive pairing, OAuth client setup, cryptographic sealing, staged Android APK signing, optional iOS `xtool` `.ipa` installation, and user-level daemon autostart in clear baby steps.

```text
You are setting up Chaos Terminal by Automatest (https://github.com/AutomatestHQ/chaos-terminal)
on this workstation for my Android phone and/or iOS device; execute this end-to-end safely,
interactively, and in numbered baby steps while asking only the minimum required questions:

1. Inspect this workstation (OS: Linux/macOS/Windows/WSL2, hostname, LAN IPv4, active physical
   NIC, Java 21/17+, Maven, Python 3.10+, tmux, Android SDK android-35 + build-tools 35.0.0,
   cloudflared, and for iOS: xtool, zip/unzip, usbmuxd or Windows usbipd-win), install or report
   any missing prerequisites, and clone or update https://github.com/AutomatestHQ/chaos-terminal.git
   (or use the current checkout).

2. Preview the cross-OS install plan first with `python3 scripts/install_and_sign.py --dry-run`
   and ask me which target I want (`[1] Companion Server`, `[2] Signed Android APK`,
   `[3] Signed iOS IPA (UI Preview)`, `[4] Companion + APK`, or `[5] All`) plus only the minimum required inputs:
   - For Android hardware-sealed pairing: my Android Wi-Fi MAC address (or phone LAN IPv4 so you
     can list neighbors via `python3 scripts/chaos_phone_fingerprint.py --list-neighbors`), factory
     device serial number (Settings -> About phone -> Status information), explicit OIDC account
     email (`--oidc-email`), and numeric OIDC `sub` (`--oidc-sub`).
   - Preferred connectivity mode: Cloudflare Quick Tunnel (`--internet-tunnel`), zero-argv
     `--cloudflared-token-file` / `CHAOSTERM_CLOUDFLARED_TOKEN`, or direct mTLS (`--port 9443` /
     `--lan-only`).

3. Android Path (when selected):
   - Run `python3 scripts/chaos_phone_fingerprint.py` with explicit `--oidc-email` and `--oidc-sub`
     flags to produce a `0600` zero-PII `lock-bundle.json`, then run
     `python3 scripts/provision_and_lock.py --bundle lock-bundle.json --skip-build` first so it
     initializes `~/.config/chaos-terminal/.chaosterm-secrets/` (`0700`; `%APPDATA%/chaos-terminal/.chaosterm-secrets/`
     on Windows) and prints my persistent Android release keystore SHA-1 fingerprint. Back up
     `android-release-signing.p12` + `android-release-signing.json` to Cloud Drive before signing
     (`--backup-dir` / `--confirm-keystore-backup`).
   - Guide me step-by-step to create my OIDC Provider OAuth 2.0 Android Client ID (Package name:
     `io.shafthq.chaosterm.android`, SHA-1: exact fingerprint printed above), wait for me to paste
     `<OIDC_CLIENT_ID>` and `0600` runtime OIDC endpoints (`OIDC_ISSUER`, `OIDC_JWKS_URI`,
     `OIDC_AUTH_ENDPOINT`, `OIDC_TOKEN_ENDPOINT`), then re-run
     `python3 scripts/provision_and_lock.py --bundle lock-bundle.json --oauth-client-id <CLIENT_ID> --confirm-keystore-backup`
     to mint mTLS 1.3 keystores, build `chaos-server/target/chaos-terminal-daemon.jar` and the signed
     APK (`android-app/build/standalone/chaosterm-android-release-signed.apk`), and verify parity via
     `python3 scripts/test_provisioning_parity.py`.

4. iOS `xtool` Path (UI Preview — NO `Xcode.xip` needed to install release `.ipa`!):
   - UI Preview Notice: the iOS app currently ships Keychain persistence, UI chrome, `NWPathMonitor`,
     and unified `chaosterm://pair/v1` URI parsing (`#418`), with live SPKI-pinned TLS 1.3 daemon
     transport tracked in `#419` (camera QR scanner in `#420`). Warn me before installing.
   - Ensure `xtool` (v1.27.0+), `zip`, `unzip`, and OS USB bridge (`usbmuxd` on Linux, `usbipd-win` on
     Windows + `usbmuxd` / `USBMUXD_SOCKET_ADDRESS` inside WSL2, or native macOS `usbmuxd`) are ready.
   - Check auth with `xtool auth status` (redacting Apple ID/tokens in any summary) and prompt me to
     run `xtool auth` interactively only if not authenticated.
   - Troubleshooting (`xtool auth` Apple error `-20970`): password sign-in may fail with Apple error
     `-20970` due to upstream `xtool-org/xtool#566` (https://github.com/xtool-org/xtool/issues/566);
     check upstream issue status/updated `xtool` release before retrying.
   - Check connected iOS devices non-blockingly with `xtool devices --no-wait`.
   - Download the latest `chaos-terminal-v<calver>-ios-unsigned.ipa` + `SHA256SUMS.txt` from GitHub
     Releases (verifying SHA-256 before install!), or on macOS optionally build from source via
     `cd apple-client/CaliberTerminalKit && xtool dev build -c release --ipa`, then install with
     `xtool install <verified-ipa-path>`.

5. Companion Daemon & Verification:
   - Run `java -jar chaos-server/target/chaos-terminal-daemon.jar --doctor` to verify all local
     security gates, configure user-level autostart via `python3 scripts/install_autostart.py`
     (`systemd --user` / macOS `LaunchAgents` / Windows `schtasks`), confirm the daemon is healthy,
     and share the signed APK / installed iOS `.ipa` details plus Single-QR SPKI pairing steps.

6. HARD SECURITY RULE: Never commit, stage, or push `.chaosterm-secrets/`, `lock-bundle*.json`,
   `chaosterm-lock.properties`, `pairing.yaml`, `devices.json`, `.p12`/`.pfx`/`.jks`/`.keystore`
   files, raw MACs/serials, Apple credentials, `Xcode.xip`, or live OAuth Client IDs, and verify
   `git status --short` shows zero modified tracked files (including immutable
   `android-app/src/main/AndroidManifest.xml`).
```
