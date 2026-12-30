#!/usr/bin/env python3
"""
test_install_autostart.py — Unit & Integration Verification Suite for Autostart Upgrade Hardening,
Zero-Drop systemd KillMode=process, Persistent JAR Staging, Legacy Service/Hook Migration, and
Diagnostic-Code PBKDF2-HMAC-SHA256 Enrollment Parity.

100% pure-offline Python 3.10+ stdlib `unittest` suite (zero network calls, zero banned brand tokens).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import chaos_phone_fingerprint as cpf  # noqa: E402
import ci_governance_gate as cgg  # noqa: E402
import install_autostart as ia  # noqa: E402
import provision_and_lock as pal  # noqa: E402


def _resolve_git_bash_dirs_on_windows() -> tuple[str, list[Path]]:
    candidates: list[Path] = []
    git_which = shutil.which("git")
    if git_which:
        git_root = Path(git_which).resolve().parent.parent
        candidates.extend([
            git_root / "usr" / "bin" / "bash.exe",
            git_root / "bin" / "bash.exe",
        ])
    for env_var, fallback in (
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramW6432", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ):
        base = Path(os.environ.get(env_var, fallback))
        candidates.extend([
            base / "Git" / "usr" / "bin" / "bash.exe",
            base / "Git" / "bin" / "bash.exe",
        ])
    which_bash = shutil.which("bash")
    if which_bash:
        low = which_bash.lower()
        if "\\system32\\" not in low and "\\syswow64\\" not in low and "\\windowsapps\\" not in low:
            candidates.append(Path(which_bash).resolve())
    for cand in candidates:
        if cand.is_file():
            git_root = cand.parent.parent.parent if cand.parent.parent.name.lower() == "usr" else cand.parent.parent
            path_dirs = [d for d in (git_root / "usr" / "bin", git_root / "bin", cand.parent) if d.is_dir()]
            return str(cand), path_dirs
    return which_bash or "bash", []


def _resolve_bash_executable() -> str:
    if os.name == "nt":
        bash_bin, _ = _resolve_git_bash_dirs_on_windows()
        return bash_bin
    return shutil.which("bash") or "/bin/bash"


def _to_bash_posix_path(path: Path) -> str:
    s = str(path)
    if os.name == "nt":
        cygpath_bin = shutil.which("cygpath")
        if not cygpath_bin:
            _, bash_dirs = _resolve_git_bash_dirs_on_windows()
            for d in bash_dirs:
                cand_cyg = d / "cygpath.exe"
                if cand_cyg.is_file():
                    cygpath_bin = str(cand_cyg)
                    break
        if cygpath_bin:
            cp = subprocess.run([cygpath_bin, "-u", s], capture_output=True, text=True, check=False)
            if cp.returncode == 0 and cp.stdout.strip():
                return cp.stdout.strip()
        norm = s.replace("\\", "/")
        if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
            return f"/{norm[0].lower()}{norm[2:]}"
        return norm
    return path.as_posix()


def _bash_env_with_current_python(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    if os.name == "nt":
        _, bash_dirs = _resolve_git_bash_dirs_on_windows()
        if bash_dirs:
            prefix = os.pathsep.join(str(d) for d in bash_dirs)
            env["PATH"] = f"{prefix}{os.pathsep}{env.get('PATH', '')}"
    env["CHAOSTERM_PYTHON_BIN"] = _to_bash_posix_path(Path(sys.executable).resolve())
    if extra:
        env.update(extra)
    return env


class AutostartUpgradeHardeningTests(unittest.TestCase):
    def test_systemd_unit_enforces_killmode_process(self) -> None:
        doctor_argv, exec_argv = ia.build_daemon_command_lists(
            java_bin=Path("/usr/bin/java"),
            daemon_jar=Path("/home/user/chaos-terminal-bin/chaos-terminal-daemon.jar"),
            mode="internet-tunnel",
        )
        unit_text = ia.render_systemd_user_unit(
            working_dir=Path("/home/user/chaos-terminal-bin"),
            doctor_argv=doctor_argv,
            exec_argv=exec_argv,
        )
        lines = unit_text.splitlines()
        service_idx = lines.index("[Service]")
        install_idx = lines.index("[Install]")
        service_block = lines[service_idx:install_idx]
        self.assertIn("KillMode=process", service_block)
        self.assertIn("UMask=0077", service_block)
        # Per-session PR_SET_NO_NEW_PRIVS is enforced by HostSudoSupport when allowSudo=false
        self.assertNotIn("NoNewPrivileges=true", service_block)
        self.assertTrue(any("--internet-tunnel" in ln and ln.startswith("ExecStart=") for ln in service_block))

    def test_persistent_jar_staging_survives_tmp_deletion_across_os_backends(self) -> None:
        with tempfile.TemporaryDirectory() as home_tmp, tempfile.TemporaryDirectory() as upgrade_tmp:
            home = Path(home_tmp).resolve()
            tmp_upgrade_dir = Path(upgrade_tmp).resolve()
            ephemeral_jar = tmp_upgrade_dir / "chaos-terminal-daemon.jar"
            jar_payload = b"PK\x03\x04FAKE_CHAOS_DAEMON_JAR_V4_PAYLOAD"
            ia.atomic_write_private_bytes(ephemeral_jar, jar_payload)

            rc = ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--daemon-jar",
                    str(ephemeral_jar),
                    "--mode",
                    "internet-tunnel",
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc, 0)

            # Delete ephemeral /tmp upgrade bundle and confirm staged JAR remains intact and referenced
            ephemeral_jar.unlink()
            self.assertFalse(ephemeral_jar.exists())

            staged_linux_jar = home / "chaos-terminal-bin" / "chaos-terminal-daemon.jar"
            self.assertTrue(staged_linux_jar.is_file())
            self.assertEqual(staged_linux_jar.read_bytes(), jar_payload)

            unit_path = home / ".config" / "systemd" / "user" / ia.SYSTEMD_SERVICE_NAME
            unit_text = unit_path.read_text(encoding="utf-8")
            self.assertIn(ia._systemd_escape_arg(str(staged_linux_jar)), unit_text)
            self.assertIn(f"WorkingDirectory={ia._systemd_escape_arg(str(staged_linux_jar.parent))}", unit_text)
            self.assertNotIn(str(tmp_upgrade_dir), unit_text)
            self.assertIn("KillMode=process", unit_text)

            # In-place re-install when source == destination must also succeed cleanly
            rc_inplace = ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--daemon-jar",
                    str(staged_linux_jar),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc_inplace, 0)
            self.assertEqual(staged_linux_jar.read_bytes(), jar_payload)

            # macOS LaunchAgent persistent staging check
            ephemeral_mac_jar = tmp_upgrade_dir / "mac-daemon.jar"
            ia.atomic_write_private_bytes(ephemeral_mac_jar, jar_payload + b"_MAC")
            rc_mac = ia.main(
                [
                    "--os",
                    "darwin",
                    "--home-dir",
                    str(home),
                    "--jar",
                    str(ephemeral_mac_jar),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc_mac, 0)
            ephemeral_mac_jar.unlink()
            plist_path = home / "Library" / "LaunchAgents" / f"{ia.LAUNCHD_LABEL}.plist"
            plist_data = plistlib.loads(plist_path.read_bytes())
            self.assertIn(str(staged_linux_jar), plist_data["ProgramArguments"])
            self.assertEqual(staged_linux_jar.read_bytes(), jar_payload + b"_MAC")

            # Windows persistent staging check (%LOCALAPPDATA%\ChaosTerminal\bin\chaos-terminal-daemon.jar)
            ephemeral_win_jar = tmp_upgrade_dir / "win-daemon.jar"
            ia.atomic_write_private_bytes(ephemeral_win_jar, jar_payload + b"_WIN")
            rc_win = ia.main(
                [
                    "install",
                    "--os",
                    "windows",
                    "--home-dir",
                    str(home),
                    "--daemon-jar",
                    str(ephemeral_win_jar),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc_win, 0)
            ephemeral_win_jar.unlink()
            staged_win_jar = home / "AppData" / "Local" / "ChaosTerminal" / "bin" / "chaos-terminal-daemon.jar"
            self.assertTrue(staged_win_jar.is_file())
            self.assertEqual(staged_win_jar.read_bytes(), jar_payload + b"_WIN")

            # --no-copy-jar opt-out preserves direct source path
            direct_jar = tmp_upgrade_dir / "direct-in-place.jar"
            ia.atomic_write_private_bytes(direct_jar, jar_payload)
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc_nocopy = ia.main(
                    [
                        "install",
                        "--os",
                        "linux",
                        "--home-dir",
                        str(home),
                        "--daemon-jar",
                        str(direct_jar),
                        "--no-copy-jar",
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc_nocopy, 0)
            self.assertIn(ia._systemd_escape_arg(str(direct_jar.resolve())), out_buf.getvalue())

    def test_cli_jar_alias_implicit_install_and_wrapper_internet_tunnel_default(self) -> None:
        parser = ia.build_arg_parser()

        args_explicit = parser.parse_args(["install", "--daemon-jar", "/tmp/a.jar"])
        self.assertEqual(args_explicit.action, "install")
        self.assertEqual(args_explicit.daemon_jar, Path("/tmp/a.jar"))

        args_implicit_alias = parser.parse_args(["--jar", "/tmp/b.jar"])
        self.assertEqual(args_implicit_alias.action, "install")
        self.assertEqual(args_implicit_alias.daemon_jar, Path("/tmp/b.jar"))

        args_implicit_daemon = parser.parse_args(["--daemon-jar", "/tmp/c.jar"])
        self.assertEqual(args_implicit_daemon.action, "install")
        self.assertEqual(args_implicit_daemon.daemon_jar, Path("/tmp/c.jar"))

        wrapper_src = SCRIPTS_DIR / "install-chaos-autostart.sh"
        self.assertTrue(wrapper_src.is_file())

        with tempfile.TemporaryDirectory() as pkg_tmp, tempfile.TemporaryDirectory() as home_tmp:
            pkg_dir = Path(pkg_tmp).resolve()
            home = Path(home_tmp).resolve()

            # Simulate extracted flat daemon release bundle where install-chaos-autostart.sh,
            # chaos-terminal-daemon.jar, and scripts/install_autostart.py sit together
            (pkg_dir / "scripts").mkdir(parents=True, exist_ok=True)
            shutil.copy2(wrapper_src, pkg_dir / "install-chaos-autostart.sh")
            shutil.copy2(SCRIPTS_DIR / "install_autostart.py", pkg_dir / "scripts" / "install_autostart.py")
            shutil.copy2(SCRIPTS_DIR / "desktop-terminal-hook.sh", pkg_dir / "scripts" / "desktop-terminal-hook.sh")
            ia.atomic_write_private_bytes(pkg_dir / "chaos-terminal-daemon.jar", b"PK\x03\x04WRAPPER_JAR")

            bash_exe = _resolve_bash_executable()
            wrapper_bash_path = _to_bash_posix_path(pkg_dir / "install-chaos-autostart.sh")
            wrapper_env = _bash_env_with_current_python()

            # 1) Default invocation -> --mode internet-tunnel & staged persistent JAR
            default_run = subprocess.run(
                [
                    bash_exe,
                    wrapper_bash_path,
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ],
                env=wrapper_env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Installed 0600 systemd user service", default_run.stdout)
            unit_path = home / ".config" / "systemd" / "user" / ia.SYSTEMD_SERVICE_NAME
            unit_txt = unit_path.read_text(encoding="utf-8")
            self.assertIn("--internet-tunnel", unit_txt)
            self.assertNotIn("--no-beacon", unit_txt)
            self.assertIn(ia._systemd_escape_arg(str(home / "chaos-terminal-bin" / "chaos-terminal-daemon.jar")), unit_txt)

            # 2) Explicit `--mode default` overrides `--mode internet-tunnel`
            override_run = subprocess.run(
                [
                    bash_exe,
                    wrapper_bash_path,
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--mode",
                    "default",
                    "--dry-run",
                ],
                env=wrapper_env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn("--internet-tunnel", override_run.stdout)
            self.assertIn("KillMode=process", override_run.stdout)

            # 3) `status` subcommand passes through without injecting install flags
            status_run = subprocess.run(
                [
                    bash_exe,
                    wrapper_bash_path,
                    "status",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--no-activate",
                ],
                env=wrapper_env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("installed=True", status_run.stdout)

            # 4) Flags before `status` still pass through without prepending `install`
            flag_first_status = subprocess.run(
                [
                    bash_exe,
                    wrapper_bash_path,
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "status",
                    "--no-activate",
                ],
                env=wrapper_env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("installed=True", flag_first_status.stdout)

            # 5) Missing JAR does not pass bogus scripts/chaos-terminal-daemon.jar on --dry-run
            (pkg_dir / "chaos-terminal-daemon.jar").unlink()
            dry_missing_jar = subprocess.run(
                [
                    bash_exe,
                    wrapper_bash_path,
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--dry-run",
                ],
                env=wrapper_env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn(ia._systemd_escape_arg(str(home / "chaos-terminal-bin" / "chaos-terminal-daemon.jar")), dry_missing_jar.stdout)

    def test_legacy_systemd_retirement_bashrc_migration_idempotency_and_hook_pty_guard(self) -> None:
        with tempfile.TemporaryDirectory() as home_tmp:
            home = Path(home_tmp).resolve()
            systemd_dir = home / ".config" / "systemd" / "user"
            wants_dir = systemd_dir / "default.target.wants"
            wants_dir.mkdir(parents=True, exist_ok=True)

            legacy_unit_a = systemd_dir / "legacy-pocket-term.service"
            legacy_unit_b = systemd_dir / "chaos-pocket-terminal.service"
            unrelated_unit = systemd_dir / "syncthing.service"
            legacy_unit_a.write_text("[Unit]\nDescription=Legacy A\n", encoding="utf-8")
            legacy_unit_b.write_text("[Unit]\nDescription=Legacy B\n", encoding="utf-8")
            unrelated_unit.write_text("[Unit]\nDescription=Unrelated\n", encoding="utf-8")
            want_link = wants_dir / legacy_unit_a.name
            try:
                os.symlink(str(legacy_unit_a), str(want_link))
            except OSError:
                want_link.write_text("[Unit]\n", encoding="utf-8")

            bashrc = home / ".bashrc"
            bashrc.write_text(
                "# User aliases\n"
                "alias ll='ls -la'\n"
                "# Commented ~/.config/old-pocket-term/desktop-terminal-hook.sh stays untouched\n"
                '[ -f "$HOME/.config/old-pocket-term/desktop-terminal-hook.sh" ] '
                '&& source "$HOME/.config/old-pocket-term/desktop-terminal-hook.sh"\n'
                "source ~/.config/other-pocket-term/desktop-terminal-hook.sh\n",
                encoding="utf-8",
            )
            os.chmod(bashrc, 0o600)

            fake_jar = home / "source-daemon.jar"
            ia.atomic_write_private_bytes(fake_jar, b"PK\x03\x04")

            recorded_cmds: list[list[str]] = []

            def _fake_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
                recorded_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with (
                mock.patch("install_autostart.shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
                mock.patch("install_autostart.subprocess.run", side_effect=_fake_run),
            ):
                rc = ia.main(
                    [
                        "install",
                        "--os",
                        "linux",
                        "--home-dir",
                        str(home),
                        "--jar",
                        str(fake_jar),
                        "--skip-doctor-preflight",
                    ]
                )
            self.assertEqual(rc, 0)

            # Verify legacy units disabled & deleted BEFORE daemon-reload and enable --now chaos-terminal.service
            self.assertFalse(legacy_unit_a.exists())
            self.assertFalse(legacy_unit_b.exists())
            self.assertFalse((wants_dir / legacy_unit_a.name).exists() or (wants_dir / legacy_unit_a.name).is_symlink())
            self.assertTrue(unrelated_unit.is_file())
            self.assertTrue((systemd_dir / ia.SYSTEMD_SERVICE_NAME).is_file())

            disable_a_idx = recorded_cmds.index(
                ["/usr/bin/systemctl", "--user", "disable", "--now", "chaos-pocket-terminal.service"]
            )
            disable_b_idx = recorded_cmds.index(
                ["/usr/bin/systemctl", "--user", "disable", "--now", "legacy-pocket-term.service"]
            )
            reload_idx = recorded_cmds.index(["/usr/bin/systemctl", "--user", "daemon-reload"])
            enable_idx = recorded_cmds.index(
                ["/usr/bin/systemctl", "--user", "enable", "--now", ia.SYSTEMD_SERVICE_NAME]
            )
            self.assertLess(disable_a_idx, reload_idx)
            self.assertLess(disable_b_idx, reload_idx)
            self.assertLess(reload_idx, enable_idx)

            # Verify desktop-terminal-hook.sh deployed to ~/.config/chaos-terminal/desktop-terminal-hook.sh (owner-only 0700)
            deployed_hook = home / ".config" / "chaos-terminal" / "desktop-terminal-hook.sh"
            self.assertTrue(deployed_hook.is_file())
            first_hook_mtime_ns = deployed_hook.stat().st_mtime_ns
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(deployed_hook.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(bashrc.stat().st_mode), 0o600)

            migrated_bashrc = bashrc.read_text(encoding="utf-8")
            self.assertIn(
                "# Commented ~/.config/old-pocket-term/desktop-terminal-hook.sh stays untouched",
                migrated_bashrc,
            )
            self.assertNotIn('"$HOME/.config/old-pocket-term/desktop-terminal-hook.sh"', migrated_bashrc)
            self.assertNotIn("~/.config/other-pocket-term/desktop-terminal-hook.sh", migrated_bashrc)
            self.assertIn(
                '[ -f "$HOME/.config/chaos-terminal/desktop-terminal-hook.sh" ] '
                '&& source "$HOME/.config/chaos-terminal/desktop-terminal-hook.sh"',
                migrated_bashrc,
            )

            # Re-running install must be 100% idempotent on ~/.bashrc
            rc_second = ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--jar",
                    str(fake_jar),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc_second, 0)
            self.assertEqual(bashrc.read_text(encoding="utf-8"), migrated_bashrc)
            self.assertEqual(deployed_hook.stat().st_mtime_ns, first_hook_mtime_ns)

        # Clean machine without prior hook must NOT have ~/.bashrc modified unless --install-shell-hook is passed
        with tempfile.TemporaryDirectory() as clean_home_tmp:
            clean_home = Path(clean_home_tmp).resolve()
            clean_bashrc = clean_home / ".bashrc"
            clean_bashrc.write_text("export EDITOR=vim\n", encoding="utf-8")
            fake_jar = clean_home / "daemon.jar"
            ia.atomic_write_private_bytes(fake_jar, b"PK\x03\x04")

            ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(clean_home),
                    "--jar",
                    str(fake_jar),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(clean_bashrc.read_text(encoding="utf-8"), "export EDITOR=vim\n")

            # Opting in via --install-shell-hook adds the canonical hook once and stays idempotent
            ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(clean_home),
                    "--jar",
                    str(fake_jar),
                    "--install-shell-hook",
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            opted_in_text = clean_bashrc.read_text(encoding="utf-8")
            self.assertIn(ia.CANONICAL_BASHRC_HOOK_LINE, opted_in_text)
            ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(clean_home),
                    "--jar",
                    str(fake_jar),
                    "--install-shell-hook",
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(clean_bashrc.read_text(encoding="utf-8"), opted_in_text)

        # Verify desktop-terminal-hook.sh skips tmux under CHAOSTERM_MANAGED_PTY and legacy *_MANAGED_PTY
        with tempfile.TemporaryDirectory() as fake_bin_tmp:
            fake_bin = Path(fake_bin_tmp).resolve()
            marker_file = fake_bin / "tmux_invoked.marker"
            marker_posix = _to_bash_posix_path(marker_file)
            fake_bin_posix = _to_bash_posix_path(fake_bin)
            fake_tmux = fake_bin / "tmux"
            fake_tmux.write_bytes(
                f"#!/usr/bin/env bash\necho INVOKED >> '{marker_posix}'\nexit 0\n".encode("utf-8")
            )
            os.chmod(fake_tmux, 0o700)
            hook_script = _to_bash_posix_path(REPO_ROOT / "scripts" / "desktop-terminal-hook.sh")

            base_env = {
                k: v
                for k, v in os.environ.items()
                if not k.endswith("_MANAGED_PTY")
                and k
                not in (
                    "TMUX",
                    "STY",
                    "ZELLIJ",
                    "ASCIINEMA_REC",
                    "VIMRUNTIME",
                    "NVIM",
                    "CHAOS_TERM_SESSION_ID",
                    "CHAOSTERM_HOOK_ACTIVE",
                    "SSH_CONNECTION",
                    "SSH_CLIENT",
                    "SSH_TTY",
                    "INSIDE_EMACS",
                    "JUPYTER_SERVER_ROOT",
                    "VSCODE_INJECTION",
                    "VSCODE_PID",
                    "CURSOR_TRACE_ID",
                    "TERMINAL_EMULATOR",
                    "TERM_PROGRAM",
                )
            }
            hook_bash_exe = _resolve_bash_executable()
            if os.name == "nt":
                _, bash_dirs = _resolve_git_bash_dirs_on_windows()
                sys_root = os.environ.get("SystemRoot", r"C:\Windows")
                win_path_parts = [str(fake_bin), *(str(d) for d in bash_dirs), str(Path(sys_root) / "System32")]
                base_env["PATH"] = os.pathsep.join(win_path_parts)
            else:
                base_env["PATH"] = f"{fake_bin_posix}:{base_env.get('PATH', '/usr/bin:/bin')}"
            base_env["DISPLAY"] = ":0"
            base_env["TERM"] = "xterm-256color"

            for env_key in ("CHAOSTERM_MANAGED_PTY", "LEGACYCLIENT_MANAGED_PTY", "CHAOS_TERM_SESSION_ID"):
                env_managed = {**base_env, env_key: "1"}
                proc = subprocess.run(
                    [hook_bash_exe, "--norc", "--noprofile", "-i", "-c", f"source '{hook_script}'; echo MANAGED_SKIP_OK"],
                    env=env_managed,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
                self.assertIn("MANAGED_SKIP_OK", proc.stdout + proc.stderr)
                self.assertFalse(marker_file.exists(), f"tmux should not have been spawned when {env_key}=1")

            # Without *_MANAGED_PTY, desktop terminal invokes tmux
            proc_unmanaged = subprocess.run(
                [hook_bash_exe, "--norc", "--noprofile", "-i", "-c", f"source '{hook_script}'; echo AFTER_HOOK"],
                env=base_env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc_unmanaged.returncode, 0)
            self.assertTrue(marker_file.is_file(), "Expected desktop hook to invoke tmux when unmanaged")

    def test_diagnostic_code_pbkdf2_210k_derivation_matches_phone_device_guard_and_java(self) -> None:
        # Reject malformed / lowercase / non-hex diagnostic codes
        for bad_code in (
            "a1b2-c3d4-e5f6-0123",
            "A1B2C3D4E5F60123",
            "A1B2-C3D4-E5F6-012",
            "G1B2-C3D4-E5F6-0123",
            "",
        ):
            with self.assertRaises(ValueError):
                pal.validate_phone_diagnostic_code(bad_code)

        # Simulate PhoneDeviceGuard.computeEnrollmentDiagnosticCode(context)
        android_id = "89abcdef01234567"
        manufacturer = "genericvendor"
        model = "MobileModelX"
        enroll_payload = f"CHAOSTERM_DEVICE_ENROLL_V1|{android_id}|{manufacturer}|{model}"
        digest_upper = hashlib.sha256(enroll_payload.encode("utf-8")).hexdigest().upper()
        diag_code = f"{digest_upper[0:4]}-{digest_upper[4:8]}-{digest_upper[8:12]}-{digest_upper[12:16]}"

        self.assertEqual(pal.validate_phone_diagnostic_code(f"  {diag_code}  "), diag_code)

        salt_hex = "11" * 32
        derived_hash = pal.derive_diagnostic_code_device_hash(salt_hex, diag_code, 210_000)
        expected_hash = hashlib.pbkdf2_hmac(
            "sha256",
            diag_code.encode("utf-8"),
            bytes.fromhex(salt_hex),
            210_000,
            dklen=32,
        ).hex()
        self.assertEqual(derived_hash, expected_hash)
        self.assertEqual(cpf.pbkdf2_sha256_hex(salt_hex, diag_code, 210_000), derived_hash)

        # Cross-verify against Java LockHashEngine / SecretKeyFactory PBKDF2WithHmacSHA256
        javac_bin = shutil.which("javac")
        java_bin = shutil.which("java")
        self.assertIsNotNone(javac_bin)
        self.assertIsNotNone(java_bin)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir).resolve()
            java_file = tmp / "DiagParityCheck.java"
            java_file.write_text(
                "import java.nio.charset.StandardCharsets;\n"
                "import java.security.MessageDigest;\n"
                "import java.util.Locale;\n"
                "import javax.crypto.SecretKeyFactory;\n"
                "import javax.crypto.spec.PBEKeySpec;\n"
                "public class DiagParityCheck {\n"
                "  static byte[] hexToBytes(String h) {\n"
                "    byte[] out = new byte[h.length() / 2];\n"
                "    for (int i = 0; i < out.length; i++)\n"
                "      out[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);\n"
                "    return out;\n"
                "  }\n"
                "  static String bytesToHex(byte[] b) {\n"
                "    StringBuilder sb = new StringBuilder(b.length * 2);\n"
                "    for (byte x : b) sb.append(String.format(\"%02x\", x & 0xff));\n"
                "    return sb.toString();\n"
                "  }\n"
                "  public static void main(String[] args) throws Exception {\n"
                "    String payload = \"CHAOSTERM_DEVICE_ENROLL_V1|\" + args[0] + \"|\" + args[1] + \"|\" + args[2];\n"
                "    String sha = bytesToHex(MessageDigest.getInstance(\"SHA-256\")\n"
                "        .digest(payload.getBytes(StandardCharsets.UTF_8))).toUpperCase(Locale.ROOT);\n"
                "    String diag = sha.substring(0,4) + \"-\" + sha.substring(4,8) + \"-\"\n"
                "        + sha.substring(8,12) + \"-\" + sha.substring(12,16);\n"
                "    PBEKeySpec spec = new PBEKeySpec(diag.toCharArray(), hexToBytes(args[3]), 210_000, 256);\n"
                "    String hash = bytesToHex(SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA256\")\n"
                "        .generateSecret(spec).getEncoded());\n"
                "    System.out.println(diag + \"|\" + hash);\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run([javac_bin, str(java_file)], check=True)
            j_proc = subprocess.run(
                [java_bin, "-cp", str(tmp), "DiagParityCheck", android_id, manufacturer, model, salt_hex],
                capture_output=True,
                text=True,
                check=True,
            )
            java_diag, java_hash = j_proc.stdout.strip().split("|", 1)
            self.assertEqual(java_diag, diag_code)
            self.assertEqual(java_hash, derived_hash)

            # Verify end-to-end provision_and_lock.py --phone-diagnostic-code override & SSAID rotation warning
            bundle = cpf.build_lock_bundle(
                host_mac="a8:5e:45:11:22:33",
                machine_id="0123456789abcdef0123456789abcdef",
                product_name="Workstation 14",
                board_name="WS14",
                host_lan_ip="192.168.1.20",
                host_iface="eth0",
                host_medium="ethernet",
                phone_mac="24:fc:e5:44:55:66",
                phone_device_payload="stale-old-signer-android-id",
                phone_binding_mode="phone_seal",
                oidc_sub="100000000000000000000",
                oidc_email="owner@example.com",
                salt_hex=salt_hex,
                iterations=210_000,
            )
            self.assertNotEqual(bundle["ALLOWED_PHONE_DEVICE_HASH"], derived_hash)
            bundle_path = tmp / "bundle.json"
            cpf.write_private_file(bundle_path, json.dumps(bundle))

            fake_repo = tmp / "sealed-worktree"
            fake_secrets = tmp / "isolated-secrets"
            err_buf = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err_buf):
                rc_seal = pal.main(
                    [
                        "--bundle",
                        str(bundle_path),
                        "--project-root",
                        str(fake_repo),
                        "--secrets-dir",
                        str(fake_secrets),
                        "--phone-diagnostic-code",
                        diag_code,
                        "--rotate-apk-keystore",
                        "--skip-build",
                    ]
                )
            self.assertEqual(rc_seal, 0)
            self.assertIn("ANDROID_ID", err_buf.getvalue())
            self.assertIn("SSAID", err_buf.getvalue())

            srv_props = (
                fake_repo / "chaos-server" / "src" / "main" / "resources" / "chaosterm-lock.properties"
            ).read_text(encoding="utf-8")
            and_props = (
                fake_repo / "android-app" / "src" / "main" / "assets" / "chaosterm-lock.properties"
            ).read_text(encoding="utf-8")
            self.assertIn(f"ALLOWED_PHONE_DEVICE_HASH={derived_hash}", srv_props)
            self.assertIn(f"ALLOWED_PHONE_DEVICE_HASH={derived_hash}", and_props)

            # Verify multi-phone allowlist sealing via repeated & --append-phone-diagnostic-code
            diag_code_b = "A1B2-C3D4-E5F6-0123"
            derived_hash_b = pal.derive_diagnostic_code_device_hash(
                salt_hex=salt_hex, diagnostic_code=diag_code_b, iterations=210_000
            )
            fake_repo_multi = tmp / "sealed-multi-worktree"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc_multi = pal.main(
                    [
                        "--bundle",
                        str(bundle_path),
                        "--project-root",
                        str(fake_repo_multi),
                        "--secrets-dir",
                        str(fake_secrets),
                        "--phone-diagnostic-code",
                        diag_code,
                        "--append-phone-diagnostic-code",
                        diag_code_b,
                        "--skip-build",
                    ]
                )
            self.assertEqual(rc_multi, 0)
            expected_dual = f"{derived_hash},{derived_hash_b}"
            srv_multi = (
                fake_repo_multi / "chaos-server" / "src" / "main" / "resources" / "chaosterm-lock.properties"
            ).read_text(encoding="utf-8")
            and_multi = (
                fake_repo_multi / "android-app" / "src" / "main" / "assets" / "chaosterm-lock.properties"
            ).read_text(encoding="utf-8")
            self.assertIn(f"ALLOWED_PHONE_DEVICE_HASH={expected_dual}", srv_multi)
            self.assertIn(f"ALLOWED_PHONE_DEVICE_HASH={expected_dual}", and_multi)

            # Repeated --phone-diagnostic-code flags + --append-phone-diagnostic-code on bundle hash + MAC CSV
            bundle_dual_mac = dict(bundle)
            second_mac_hash = cpf.pbkdf2_sha256_hex(salt_hex, "24:fc:e5:77:88:99", 210_000)
            bundle_dual_mac["ALLOWED_PHONE_MAC_HASH"] = f"{bundle['ALLOWED_PHONE_MAC_HASH']},{second_mac_hash}"
            bundle_dual_mac_path = tmp / "bundle-dual-mac.json"
            cpf.write_private_file(bundle_dual_mac_path, json.dumps(bundle_dual_mac))

            fake_repo_append = tmp / "sealed-append-worktree"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc_append = pal.main(
                    [
                        "--bundle",
                        str(bundle_dual_mac_path),
                        "--project-root",
                        str(fake_repo_append),
                        "--secrets-dir",
                        str(fake_secrets),
                        "--append-phone-diagnostic-code",
                        diag_code_b,
                        "--skip-build",
                    ]
                )
            self.assertEqual(rc_append, 0)
            srv_append = (
                fake_repo_append / "chaos-server" / "src" / "main" / "resources" / "chaosterm-lock.properties"
            ).read_text(encoding="utf-8")
            self.assertIn(
                f"ALLOWED_PHONE_DEVICE_HASH={bundle['ALLOWED_PHONE_DEVICE_HASH']},{derived_hash_b}",
                srv_append,
            )
            self.assertIn(
                f"ALLOWED_PHONE_MAC_HASH={bundle['ALLOWED_PHONE_MAC_HASH']},{second_mac_hash}",
                srv_append,
            )

            # Repeated --phone-diagnostic-code produces identical dual allowlist
            fake_repo_repeat = tmp / "sealed-repeat-worktree"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc_repeat = pal.main(
                    [
                        "--bundle",
                        str(bundle_path),
                        "--project-root",
                        str(fake_repo_repeat),
                        "--secrets-dir",
                        str(fake_secrets),
                        "--phone-diagnostic-code",
                        diag_code,
                        "--phone-diagnostic-code",
                        diag_code_b,
                        "--skip-build",
                    ]
                )
            self.assertEqual(rc_repeat, 0)
            self.assertIn(
                f"ALLOWED_PHONE_DEVICE_HASH={expected_dual}",
                (
                    fake_repo_repeat / "android-app" / "src" / "main" / "assets" / "chaosterm-lock.properties"
                ).read_text(encoding="utf-8"),
            )

            # main() exits 2 on malformed --append-phone-diagnostic-code and cites the right flag
            err_bad = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err_bad):
                rc_bad = pal.main(
                    [
                        "--bundle",
                        str(bundle_path),
                        "--project-root",
                        str(fake_repo_repeat),
                        "--secrets-dir",
                        str(fake_secrets),
                        "--append-phone-diagnostic-code",
                        "BAD-CODE",
                        "--skip-build",
                    ]
                )
            self.assertEqual(rc_bad, 2)
            self.assertIn("--append-phone-diagnostic-code", err_bad.getvalue())

            # Comma-separated single flag + duplicate deduplication + merge at 16 with duplicate
            csv_dedup = pal.derive_diagnostic_code_device_hashes(
                salt_hex=salt_hex,
                diagnostic_codes=[f"{diag_code},{diag_code_b},{diag_code}"],
                iterations=210_000,
            )
            self.assertEqual(csv_dedup, expected_dual)
            full_16 = ",".join(f"{i:02x}" * 32 for i in range(pal.MAX_ALLOWLIST_HASHES))
            self.assertEqual(
                pal.merge_allowed_hash_csv(full_16, ["00" * 32], "ALLOWED_PHONE_DEVICE_HASH"),
                full_16,
            )

            # Malformed CSV allowlist entries, empty segments, and > MAX_ALLOWLIST_HASHES fail closed
            with self.assertRaises(ValueError):
                pal.validate_hex64_csv(f"{derived_hash},", "ALLOWED_PHONE_DEVICE_HASH")
            with self.assertRaises(ValueError):
                pal.validate_hex64_csv(f"{derived_hash},not-hex", "ALLOWED_PHONE_DEVICE_HASH")
            with self.assertRaises(ValueError):
                pal.validate_hex64_csv(
                    ",".join(f"{i:02x}" * 32 for i in range(pal.MAX_ALLOWLIST_HASHES + 1)),
                    "ALLOWED_PHONE_DEVICE_HASH",
                )
            with self.assertRaises(ValueError):
                pal.merge_allowed_hash_csv(
                    full_16,
                    ["ff" * 32],
                    "ALLOWED_PHONE_DEVICE_HASH",
                )
            with self.assertRaisesRegex(ValueError, "--append-phone-diagnostic-code"):
                pal.derive_diagnostic_code_device_hashes(
                    salt_hex=salt_hex,
                    diagnostic_codes=[f"{diag_code},"],
                    iterations=210_000,
                    flag_name="--append-phone-diagnostic-code",
                )
            with self.assertRaises(ValueError):
                pal.derive_diagnostic_code_device_hashes(
                    salt_hex=salt_hex,
                    diagnostic_codes=[f",{diag_code_b}"],
                    iterations=210_000,
                )

    def test_release_workflow_packages_wrapper_and_hook_cleanly(self) -> None:
        release_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/install-chaos-autostart.sh", release_yml)
        self.assertIn("scripts/desktop-terminal-hook.sh", release_yml)
        self.assertIn("bridges/windows_conpty_bridge.ps1", release_yml)
        self.assertIn("bridges/windows_desktop_attach.ps1", release_yml)
        self.assertIn("bridges/posix_desktop_attach.py", release_yml)
        self.assertIn("--ephemeral-debug-keystore", release_yml)
        self.assertEqual(cgg.check_hygiene(REPO_ROOT), [])

    def test_v43_upgrade_preserves_lock_and_secrets_and_windows_running_task_restart(self) -> None:
        with tempfile.TemporaryDirectory() as home_tmp:
            home = Path(home_tmp).resolve()
            cfg_dir = home / ".config" / "chaos-terminal"
            secrets_dir = cfg_dir / ".chaosterm-secrets"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            secrets_dir.mkdir(parents=True, exist_ok=True)
            lock_props = cfg_dir / "chaosterm-lock.properties"
            ks_file = secrets_dir / "android-release-signing.p12"
            lock_payload = b"LOCKED_PRODUCTION_BUILD=true\nCHAOS_HARDWARE_LOCK_HASH=deadbeef\n"
            ks_payload = b"FAKE_PERSISTENT_P12_BYTES"
            lock_props.write_bytes(lock_payload)
            ks_file.write_bytes(ks_payload)

            with mock.patch("install_autostart._apply_owner_only_chmod", wraps=ia._apply_owner_only_chmod) as chmod_spy:
                ia.verify_existing_lock_and_secrets(target_os="linux", home_dir=home, apply_permissions=True)
            chmod_targets = {call.args[0] for call in chmod_spy.call_args_list}
            self.assertIn(lock_props, chmod_targets)
            self.assertIn(ks_file, chmod_targets)
            self.assertEqual(lock_props.read_bytes(), lock_payload)
            self.assertEqual(ks_file.read_bytes(), ks_payload)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(lock_props.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(ks_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(secrets_dir.stat().st_mode), 0o700)

            # Verify Windows running task stops before replacing staged JAR and restarts after upgrade
            fake_jar = home / "new-daemon.jar"
            ia.atomic_write_private_bytes(fake_jar, b"PK\x03\x04NEW_WIN_JAR")
            existing_win_jar = ia.resolve_persistent_jar_path("windows", home_dir=home)
            existing_win_jar.parent.mkdir(parents=True, exist_ok=True)
            existing_win_jar.write_bytes(b"PK\x03\x04OLD_WIN_JAR")

            win_events: list[list[str]] = []

            def _fake_win_upgrade(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
                win_events.append(list(cmd))
                if "/Query" in cmd and ia.WINDOWS_TASK_NAME in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="Status: Running\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with (
                mock.patch("install_autostart.shutil.which", side_effect=lambda name: f"C:/Windows/System32/{name}.exe"),
                mock.patch("install_autostart.subprocess.run", side_effect=_fake_win_upgrade),
            ):
                rc = ia.main(
                    [
                        "install",
                        "--os",
                        "windows",
                        "--home-dir",
                        str(home),
                        "--daemon-jar",
                        str(fake_jar),
                        "--skip-doctor-preflight",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(existing_win_jar.read_bytes(), b"PK\x03\x04NEW_WIN_JAR")
            end_idx = next(i for i, c in enumerate(win_events) if "/End" in c and ia.WINDOWS_TASK_NAME in c)
            create_idx = next(i for i, c in enumerate(win_events) if "/Create" in c and ia.WINDOWS_TASK_NAME in c)
            run_idx = next(i for i, c in enumerate(win_events) if "/Run" in c and ia.WINDOWS_TASK_NAME in c)
            self.assertLess(end_idx, create_idx)
            self.assertLess(create_idx, run_idx)

            # Verify running legacy Windows task triggers /End -> /Create -> /Run on replacement task
            legacy_win_events: list[list[str]] = []

            def _fake_legacy_win_upgrade(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
                legacy_win_events.append(list(cmd))
                if "/Query" in cmd and "ChaosPocketTerminalDaemon" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="Status: Running\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with (
                mock.patch("install_autostart.shutil.which", side_effect=lambda name: f"C:/Windows/System32/{name}.exe"),
                mock.patch("install_autostart.subprocess.run", side_effect=_fake_legacy_win_upgrade),
            ):
                rc_leg = ia.main(
                    [
                        "install",
                        "--os",
                        "windows",
                        "--home-dir",
                        str(home),
                        "--daemon-jar",
                        str(fake_jar),
                        "--skip-doctor-preflight",
                    ]
                )
            self.assertEqual(rc_leg, 0)
            leg_end = next(i for i, c in enumerate(legacy_win_events) if "/End" in c and "ChaosPocketTerminalDaemon" in c)
            leg_create = next(i for i, c in enumerate(legacy_win_events) if "/Create" in c and ia.WINDOWS_TASK_NAME in c)
            leg_run = next(i for i, c in enumerate(legacy_win_events) if "/Run" in c and ia.WINDOWS_TASK_NAME in c)
            self.assertLess(leg_end, leg_create)
            self.assertLess(leg_create, leg_run)


    def test_issue32_active_systemd_runtime_killmode_dropin_verified_before_restart_and_cleaned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp).resolve()
            home = tmp_root / "home"
            home.mkdir(parents=True)
            systemd_dir = home / ".config" / "systemd" / "user"
            systemd_dir.mkdir(parents=True)
            (systemd_dir / "chaos-terminal.service").write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
            (systemd_dir / "legacy-pocket-term.service").write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")

            jar = tmp_root / "chaos-terminal-daemon.jar"
            jar.write_bytes(b"PK\x03\x04fake-jar")
            java_bin = tmp_root / "java"
            java_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(java_bin, 0o700)

            events: list[str] = []
            main_dropin = systemd_dir / "chaos-terminal.service.d" / "killmode.conf"
            leg_dropin = systemd_dir / "legacy-pocket-term.service.d" / "killmode.conf"

            def fake_run(argv, **kwargs):
                cmd = list(argv)
                events.append(" ".join(cmd))
                if "is-active" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="active\n", stderr="")
                if "show" in cmd and "KillMode" in cmd:
                    unit = cmd[cmd.index("show") + 1]
                    target_dropin = main_dropin if unit == "chaos-terminal.service" else leg_dropin
                    self.assertTrue(target_dropin.is_file())
                    self.assertIn("KillMode=process", target_dropin.read_text(encoding="utf-8"))
                    return subprocess.CompletedProcess(cmd, 0, stdout="process\n", stderr="")
                if "disable" in cmd or "restart" in cmd:
                    self.assertTrue(main_dropin.is_file())
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with unittest.mock.patch("shutil.which", side_effect=lambda b: f"/usr/bin/{b}"), \
                 unittest.mock.patch("subprocess.run", side_effect=fake_run):
                rc = ia.main([
                    "install",
                    "--os", "linux",
                    "--home-dir", str(home),
                    "--daemon-jar", str(jar),
                    "--java-bin", str(java_bin),
                    "--skip-doctor-preflight",
                ])
            self.assertEqual(rc, 0)
            self.assertFalse(main_dropin.exists())
            self.assertFalse(leg_dropin.exists())
            show_main_idx = events.index("/usr/bin/systemctl --user show chaos-terminal.service -p KillMode --value")
            show_leg_idx = events.index("/usr/bin/systemctl --user show legacy-pocket-term.service -p KillMode --value")
            disable_leg_idx = events.index("/usr/bin/systemctl --user disable --now legacy-pocket-term.service")
            restart_main_idx = events.index("/usr/bin/systemctl --user restart chaos-terminal.service")
            self.assertLess(show_leg_idx, disable_leg_idx)
            self.assertLess(show_main_idx, restart_main_idx)
            self.assertEqual(events[-1], "/usr/bin/systemctl --user daemon-reload")

    def test_simulated_windows_and_darwin_platform_modes_and_owner_only_mask(self) -> None:
        self.assertEqual(ia._owner_only_file_mode(0o755), 0o700)
        self.assertEqual(ia._owner_only_file_mode(0o644), 0o600)
        self.assertEqual(
            ia.normalize_cli_path(Path("/c/Users/tester/daemon.jar"), is_windows_host=True),
            Path("C:/Users/tester/daemon.jar"),
        )
        self.assertEqual(
            ia.normalize_cli_path(Path("/var/tmp/daemon.jar"), is_windows_host=False),
            Path("/var/tmp/daemon.jar"),
        )
        with mock.patch("install_autostart.platform.system", return_value="Windows"):
            self.assertEqual(ia.detect_target_os("auto"), "windows")
        with mock.patch("install_autostart.platform.system", return_value="Darwin"):
            self.assertEqual(ia.detect_target_os("auto"), "darwin")

    def test_p0_upg_01_overwrites_legacy_hook_paths_and_strips_multiline_inline_bashrc_tmux_blocks(self) -> None:
        canonical_hook_src = REPO_ROOT / "scripts" / "desktop-terminal-hook.sh"
        canonical_bytes = canonical_hook_src.read_bytes()
        stale_unguarded_hook = "#!/usr/bin/env bash\ntmux new-session -A -s chaos-desk-legacy\n"

        with tempfile.TemporaryDirectory() as home_tmp:
            home = Path(home_tmp).resolve()
            legacy_dot_chaos = home / ".chaos-terminal" / "desktop-terminal-hook.sh"
            legacy_dot_pocket = home / ".old-pocket-term" / "desktop-terminal-hook.sh"
            legacy_cfg_pocket = home / ".config" / "chaos-pocket-terminal" / "desktop-terminal-hook.sh"
            for leg in (legacy_dot_chaos, legacy_dot_pocket, legacy_cfg_pocket):
                leg.parent.mkdir(parents=True, exist_ok=True)
                leg.write_text(stale_unguarded_hook, encoding="utf-8")
                if os.name != "nt":
                    os.chmod(leg, 0o600)

            bashrc = home / ".bashrc"
            inline_v3_bashrc = (
                "# Existing user environment\n"
                "export PATH=\"$HOME/.local/bin:$PATH\"\n"
                "if [ -d \"$HOME/bin\" ]; then\n"
                "  export PATH=\"$HOME/bin:$PATH\"\n"
                "fi\n\n"
                "# Chaos Terminal desktop hook (legacy v3.x inline)\n"
                "if [[ $- == *i* ]] \\\n"
                "   && [ -z \"${TMUX:-}\" ] \\\n"
                "   && [ -n \"${DISPLAY:-}\" ]; then\n"
                "  if tmux new-session -A -s \"chaos-desk-$$\"; then\n"
                "    exit 0\n"
                "  fi\n"
                "fi\n\n"
                "# >>> old-pocket-term hook >>>\n"
                "[ -z \"$TMUX\" ] && tmux new-session -A -s \"legacy-desk-0\"\n"
                "# <<< old-pocket-term hook <<<\n"
                "alias gs='git status -sb'\n"
            )
            bashrc.write_text(inline_v3_bashrc, encoding="utf-8")
            if os.name != "nt":
                os.chmod(bashrc, 0o600)

            fake_jar = home / "source-daemon.jar"
            ia.atomic_write_private_bytes(fake_jar, b"PK\x03\x04")

            rc = ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--jar",
                    str(fake_jar),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc, 0)

            # 1) Canonical + ALL pre-existing legacy hook paths overwritten with 0o700 guarded hook
            canonical_deployed = home / ".config" / "chaos-terminal" / "desktop-terminal-hook.sh"
            for target in (canonical_deployed, legacy_dot_chaos, legacy_dot_pocket, legacy_cfg_pocket):
                self.assertTrue(target.is_file(), f"Missing deployed hook: {target}")
                self.assertEqual(target.read_bytes(), canonical_bytes)
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)

            # 2) Multi-line inline v3.x/v4.0.0 tmux blocks stripped, unrelated `if` & aliases preserved,
            #    canonical guarded external source line emitted once, and .bashrc.bak created!
            migrated = bashrc.read_text(encoding="utf-8")
            self.assertIn('if [ -d "$HOME/bin" ]; then', migrated)
            self.assertIn("alias gs='git status -sb'", migrated)
            self.assertNotIn("tmux new-session", migrated)
            self.assertNotIn("chaos-desk-", migrated)
            self.assertNotIn("legacy-desk-", migrated)
            self.assertEqual(migrated.count("desktop-terminal-hook.sh"), 2)  # [ -f "..." ] && . "..."
            self.assertIn(ia.CANONICAL_BASHRC_HOOK_LINE, migrated)

            bak = home / ".bashrc.bak"
            self.assertTrue(bak.is_file())
            self.assertEqual(bak.read_text(encoding="utf-8"), inline_v3_bashrc)

            # 3) Second run is 100% idempotent
            rc2 = ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--jar",
                    str(fake_jar),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(bashrc.read_text(encoding="utf-8"), migrated)



    def test_legacy_macos_launchd_and_windows_schtasks_retirement(self) -> None:
        with tempfile.TemporaryDirectory() as home_tmp:
            home = Path(home_tmp).resolve()
            fake_jar = home / "source-daemon.jar"
            ia.atomic_write_private_bytes(fake_jar, b"PK\x03\x04CROSS_OS_JAR")

            launch_agents = home / "Library" / "LaunchAgents"
            launch_agents.mkdir(parents=True, exist_ok=True)
            legacy_plist = launch_agents / "io.shafthq.chaosterm.daemon.plist"
            legacy_plist.write_text("<plist/>", encoding="utf-8")

            rc_mac = ia.main(
                [
                    "install",
                    "--os",
                    "darwin",
                    "--home-dir",
                    str(home),
                    "--daemon-jar",
                    str(fake_jar),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc_mac, 0)
            self.assertFalse(legacy_plist.exists())
            new_plist = launch_agents / "org.automatest.chaos-terminal.plist"
            self.assertTrue(new_plist.is_file())
            plist_data = plistlib.loads(new_plist.read_bytes())
            self.assertEqual(plist_data["Label"], "org.automatest.chaos-terminal")
            self.assertIn("/opt/homebrew/bin", plist_data["EnvironmentVariables"]["PATH"])

            win_cfg = home / ".config" / "chaos-terminal"
            win_cfg.mkdir(parents=True, exist_ok=True)
            legacy_win_cmd = win_cfg / "ChaosPocketTerminalDaemon.cmd"
            legacy_win_cmd.write_text("@echo off\r\n", encoding="utf-8")

            recorded_win_cmds: list[list[str]] = []

            def _fake_win_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
                recorded_win_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with (
                mock.patch("install_autostart.shutil.which", side_effect=lambda name: f"C:/Windows/System32/{name}.exe"),
                mock.patch("install_autostart.subprocess.run", side_effect=_fake_win_run),
            ):
                rc_win = ia.main(
                    [
                        "install",
                        "--os",
                        "windows",
                        "--home-dir",
                        str(home),
                        "--daemon-jar",
                        str(fake_jar),
                        "--skip-doctor-preflight",
                    ]
                )
            self.assertEqual(rc_win, 0)
            self.assertFalse(legacy_win_cmd.exists())
            self.assertTrue(any("ChaosPocketTerminalDaemon" in cmd and "/Delete" in cmd for cmd in recorded_win_cmds))
            self.assertTrue(any("ChaosTerminalDaemon" in cmd and "/Create" in cmd for cmd in recorded_win_cmds))



    def test_sourcing_install_chaos_autostart_sh_does_not_terminate_calling_shell(self) -> None:
        wrapper = Path(__file__).resolve().parent / "install-chaos-autostart.sh"
        wrapper_posix = _to_bash_posix_path(wrapper)
        proc = subprocess.run(
            [
                _resolve_bash_executable(),
                "-c",
                f'. "{wrapper_posix}" --help >/dev/null && case $- in *e*) echo ERREXIT_LEAKED;; *) printf "SHELL_SURVIVED";; esac',
            ],
            env=_bash_env_with_current_python(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(proc.stdout, "SHELL_SURVIVED")

    def test_print_install_paths_and_status_diagnostics_across_oses(self) -> None:
        wrapper_src = SCRIPTS_DIR / "install-chaos-autostart.sh"
        bash_exe = _resolve_bash_executable()
        wrapper_env = _bash_env_with_current_python()

        with tempfile.TemporaryDirectory() as home_tmp:
            home = Path(home_tmp).resolve()
            # 1) Wrapper --print-paths and --print-install-paths pass through cleanly without creating files
            for flag in ("--print-paths", "--print-install-paths"):
                for os_name, expected_jar_suffix in (
                    ("linux", str(Path("chaos-terminal-bin") / "chaos-terminal-daemon.jar")),
                    ("darwin", str(Path("chaos-terminal-bin") / "chaos-terminal-daemon.jar")),
                    ("windows", str(Path("AppData") / "Local" / "ChaosTerminal" / "bin" / "chaos-terminal-daemon.jar")),
                ):
                    proc = subprocess.run(
                        [
                            bash_exe,
                            _to_bash_posix_path(wrapper_src),
                            flag,
                            "--os",
                            os_name,
                            "--home-dir",
                            str(home),
                        ],
                        env=wrapper_env,
                        capture_output=True,
                        text=True,
                        check=True,
                    )
                    payload = json.loads(proc.stdout)
                    self.assertEqual(payload["os"], os_name)
                    self.assertTrue(payload["persistent_jar"].endswith(expected_jar_suffix), msg=payload)
                    self.assertIn("config_dir", payload)
                    self.assertIn("vault_dir", payload)
                    self.assertIn("lock_properties", payload)
                    self.assertIn("service_file", payload)
            # Ensure --print-paths did not mutate the isolated home directory
            self.assertEqual(list(home.iterdir()), [])

            # 2) Detect drifted unit pointing to legacy ~/.local/share/chaos-terminal or .jar.bak path
            systemd_dir = home / ".config" / "systemd" / "user"
            systemd_dir.mkdir(parents=True, exist_ok=True)
            unit_file = systemd_dir / ia.SYSTEMD_SERVICE_NAME
            unit_file.write_text(
                "[Service]\nKillMode=process\n"
                f"ExecStart=/usr/bin/java -jar {home}/.local/share/chaos-terminal/chaos-terminal-daemon.jar\n",
                encoding="utf-8",
            )
            drift_buf = io.StringIO()
            with redirect_stdout(drift_buf):
                rc_drift = ia.main(
                    ["status", "--os", "linux", "--home-dir", str(home), "--no-activate", "--json"]
                )
            self.assertEqual(rc_drift, 0)
            drift_json = json.loads(drift_buf.getvalue())
            self.assertTrue(drift_json["installed"])
            self.assertFalse(drift_json["jar_exists"])
            self.assertFalse(drift_json["service_jar_matches_canonical"])
            self.assertEqual(drift_json["kill_mode"], "process")

            # Prefix match against canonical_jar.bak must NOT falsely match canonical_jar
            canonical_jar = home / "chaos-terminal-bin" / "chaos-terminal-daemon.jar"
            unit_file.write_text(
                f"[Service]\nKillMode=process\nExecStart=/usr/bin/java -jar {canonical_jar}.bak\n",
                encoding="utf-8",
            )
            bak_info = ia.inspect_installed_service("linux", unit_file, canonical_jar)
            self.assertFalse(bak_info["service_jar_matches_canonical"])

    def test_wrapper_install_status_uninstall_smoke_preserves_killmode_perms_and_hides_secrets(self) -> None:
        wrapper_src = SCRIPTS_DIR / "install-chaos-autostart.sh"
        bash_exe = _resolve_bash_executable()
        wrapper_env = _bash_env_with_current_python()

        lock_probe_marker = "test-lock-probe-marker"
        tunnel_probe_marker = "test-tunnel-probe-marker"

        with tempfile.TemporaryDirectory() as pkg_tmp, tempfile.TemporaryDirectory() as home_tmp:
            pkg_dir = Path(pkg_tmp).resolve()
            home = Path(home_tmp).resolve()
            (pkg_dir / "scripts").mkdir(parents=True, exist_ok=True)
            shutil.copy2(wrapper_src, pkg_dir / "install-chaos-autostart.sh")
            shutil.copy2(SCRIPTS_DIR / "install_autostart.py", pkg_dir / "scripts" / "install_autostart.py")
            shutil.copy2(SCRIPTS_DIR / "desktop-terminal-hook.sh", pkg_dir / "scripts" / "desktop-terminal-hook.sh")
            ia.atomic_write_private_bytes(pkg_dir / "chaos-terminal-daemon.jar", b"PK\x03\x04SMOKE_JAR")

            cfg_dir = home / ".config" / "chaos-terminal"
            secrets_dir = cfg_dir / ".chaosterm-secrets"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            secrets_dir.mkdir(parents=True, exist_ok=True)
            lock_file = cfg_dir / "chaosterm-lock.properties"
            token_file = cfg_dir / "cf-token.txt"
            p12_file = secrets_dir / "android-release-signing.p12"
            ia.atomic_write_private_bytes(lock_file, f"SERVER_KEYSTORE_PASSWORD={lock_probe_marker}\n".encode("utf-8"))
            ia.atomic_write_private_bytes(token_file, f"{tunnel_probe_marker}\n".encode("utf-8"))
            ia.atomic_write_private_bytes(p12_file, b"FAKE_P12_STORE")

            wrapper_posix = _to_bash_posix_path(pkg_dir / "install-chaos-autostart.sh")
            install_proc = subprocess.run(
                [
                    bash_exe,
                    wrapper_posix,
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--config",
                    str(lock_file),
                    "--cloudflared-token-file",
                    str(token_file),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ],
                env=wrapper_env,
                capture_output=True,
                text=True,
                check=True,
            )
            install_logs = install_proc.stdout + install_proc.stderr
            self.assertNotIn(lock_probe_marker, install_logs)
            self.assertNotIn(tunnel_probe_marker, install_logs)

            unit_file = home / ".config" / "systemd" / "user" / ia.SYSTEMD_SERVICE_NAME
            unit_text = unit_file.read_text(encoding="utf-8")
            self.assertIn("KillMode=process", unit_text)
            self.assertIn("UMask=0077", unit_text)
            self.assertIn("--cloudflared-token-file", unit_text)
            self.assertNotIn(lock_probe_marker, unit_text)
            self.assertNotIn(tunnel_probe_marker, unit_text)

            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(unit_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(lock_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(p12_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(secrets_dir.stat().st_mode), 0o700)

            status_proc = subprocess.run(
                [
                    bash_exe,
                    wrapper_posix,
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "status",
                    "--no-activate",
                ],
                env=wrapper_env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("installed=True", status_proc.stdout)
            self.assertIn("jar_exists=True", status_proc.stdout)
            self.assertIn("lock_exists=True", status_proc.stdout)
            self.assertIn("service_jar_matches_canonical=True", status_proc.stdout)
            self.assertIn("kill_mode=process", status_proc.stdout)
            self.assertNotIn(lock_probe_marker, status_proc.stdout + status_proc.stderr)
            self.assertNotIn(tunnel_probe_marker, status_proc.stdout + status_proc.stderr)

            uninstall_proc = subprocess.run(
                [
                    bash_exe,
                    wrapper_posix,
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "uninstall",
                    "--no-activate",
                ],
                env=wrapper_env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Removed autostart configuration", uninstall_proc.stdout)
            self.assertFalse(unit_file.exists())
            # Uninstall must preserve user credentials & signing secrets
            self.assertTrue(lock_file.is_file())
            self.assertTrue(p12_file.is_file())

            # Symlinked --config must be rejected before .resolve() dereferences it
            symlink_cfg = home / "symlink-lock.properties"
            try:
                os.symlink(str(lock_file), str(symlink_cfg))
            except OSError:
                symlink_cfg = None
            if symlink_cfg is not None:
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc_sym = ia.main(
                        [
                            "install",
                            "--os",
                            "linux",
                            "--home-dir",
                            str(home),
                            "--daemon-jar",
                            str(pkg_dir / "chaos-terminal-daemon.jar"),
                            "--config",
                            str(symlink_cfg),
                            "--no-activate",
                            "--skip-doctor-preflight",
                        ]
                    )
                self.assertEqual(rc_sym, 2)
                self.assertIn("non-symlinked", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
