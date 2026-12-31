#!/usr/bin/env python3
"""
test_ci_governance_gate.py — Comprehensive Unit & Adversarial Regression Suite for ci_governance_gate.py
(plus Swimlane 4B provisioning, route-metric, keystore-safeguard, and cross-OS autostart unit checks).

Uses Python 3.10+ stdlib `unittest` and `tempfile` only (zero network, zero personal hardware tokens).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import stat
import sys
import tempfile
import time
import unittest
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import ci_governance_gate as cgg  # noqa: E402
import install_autostart as ia  # noqa: E402
import provision_and_lock as pal  # noqa: E402
import chaos_phone_fingerprint as rpf  # noqa: E402


def _seed_valid_synthetic_repo(root: Path) -> None:
    """Populate a minimal 10-host + Java/Manifest/Ledger synthetic repository satisfying all 5 sub-gates."""
    forbidden_globs = list(cgg.DEFAULT_FORBIDDEN_GIT_GLOBS)

    agents_body = "\n".join(
        [
            "# ChaosTerminal — Canonical Agent Governance",
            "",
            "## Identity & Naming Bridge",
            "Maps ChaosTerminal (*by Automatest*, `v3.5.0`) to `io.shafthq.chaosterm` (`versionCode=12`).",
            "",
            "## Module & Entry-Point Map",
            "- See [docs/INDEX.md](docs/INDEX.md) and [ARCHITECTURE.md](ARCHITECTURE.md).",
            "",
            "## Canonical Commands",
            "- `mvn -B -ntp clean package`",
            "",
            "## Non-Negotiable Invariants",
            "- Zero-PII, TLS 1.3 leaf SPKI pinning (`PinnedMtlsFactory.java`), `-Werror`.",
            "",
            "## Progressive L1/L2 Routing & Retrospectives",
            "- Read [ACTIVE_INVARIANTS.md](docs/retrospectives/ACTIVE_INVARIANTS.md) and [SECURITY.md](SECURITY.md).",
            "",
        ]
    )
    sha = cgg.compute_agents_contract_sha256(agents_body)
    agents_stamped = f"<!-- GOVERNANCE-CONTRACT-SHA256: {sha} -->\n{agents_body}"
    (root / "AGENTS.md").write_text(agents_stamped, encoding="utf-8")

    assert cgg.compute_agents_contract_sha256(agents_stamped) == sha

    at_shim = (
        f"<!-- GOVERNANCE-CONTRACT-SHA256: {sha} -->\n"
        "@AGENTS.md\n\n"
        "Follow `AGENTS.md` and run `python3 scripts/retro_ledger.py query --path <file>`.\n"
    )
    prose_shim = (
        f"<!-- GOVERNANCE-CONTRACT-SHA256: {sha} -->\n"
        "# ChaosTerminal\n"
        "Read and enforce `AGENTS.md` (zero duplicate rules).\n"
    )
    cursor_shim = (
        "---\n"
        "description: Canonical repository governance\n"
        "alwaysApply: true\n"
        "---\n"
        f"<!-- GOVERNANCE-CONTRACT-SHA256: {sha} -->\n"
        "Read and enforce `@AGENTS.md`.\n"
    )

    for rel, body in (
        ("CLAUDE.md", at_shim),
        ("GEMINI.md", at_shim),
        (".github/copilot-instructions.md", prose_shim),
        (".grok/instructions.md", prose_shim),
        (".cursor/rules/00-governance.mdc", cursor_shim),
        (".clinerules", prose_shim),
        (".windsurfrules", prose_shim),
    ):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")

    claude_deny = [f"Read({g})" for g in forbidden_globs] + [f"Edit({g})" for g in forbidden_globs]
    (root / ".claude").mkdir(parents=True, exist_ok=True)
    (root / ".claude/settings.json").write_text(
        json.dumps({"permissions": {"deny": claude_deny}}, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )

    (root / ".gemini").mkdir(parents=True, exist_ok=True)
    (root / ".gemini/settings.json").write_text(
        json.dumps(
            {"contextFileName": "AGENTS.md", "fileFiltering": {"respectGitIgnore": True, "exclude": forbidden_globs}},
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )

    (root / ".grok").mkdir(parents=True, exist_ok=True)
    (root / ".grok/config.toml").write_text(
        'instructions_files = ["AGENTS.md"]\n' f"ignore_paths = {json.dumps(forbidden_globs)}\n",
        encoding="utf-8",
    )

    (root / ".codex").mkdir(parents=True, exist_ok=True)
    (root / ".codex/config.toml").write_text(
        'project_doc = "AGENTS.md"\n'
        "project_doc_max_bytes = 16384\n"
        f"protected_globs = {json.dumps(forbidden_globs)}\n",
        encoding="utf-8",
    )

    (root / ".opencode").mkdir(parents=True, exist_ok=True)
    (root / ".opencode/opencode.json").write_text(
        json.dumps({"instructions": ["AGENTS.md"], "watcher": {"ignore": forbidden_globs}}, separators=(",", ":"))
        + "\n",
        encoding="utf-8",
    )

    (root / "llms.txt").write_text(
        "# ChaosTerminal\n\n"
        "> Zero-trust hardware-locked mobile terminal multiplexer.\n\n"
        "## Core Governance\n"
        "- [AGENTS.md](AGENTS.md)\n"
        "- [ARCHITECTURE.md](ARCHITECTURE.md)\n"
        "- [SECURITY.md](SECURITY.md)\n"
        "- [README.md](README.md)\n"
        "- [docs/INDEX.md](docs/INDEX.md)\n",
        encoding="utf-8",
    )

    (root / "README.md").write_text(
        "# ChaosTerminal\n\n"
        "## One-Line Agentic Setup Prompt\n"
        "See [docs/INDEX.md](docs/INDEX.md#overview) and [AGENTS.md](AGENTS.md).\n\n"
        "## Manual Pairing & Setup\n"
        "Read [SECURITY.md](SECURITY.md) and [ARCHITECTURE.md](ARCHITECTURE.md).\n",
        encoding="utf-8",
    )
    (root / "ARCHITECTURE.md").write_text(
        "# Architecture\n\n"
        "release `3.5.0`.\n\n"
        "## 1. Identity & Backward-Compatibility Naming Bridge\n"
        "| Android App | `io.shafthq.chaosterm.android` (`versionCode=12`) |\n"
        "Uses `KernelArpMacGate.java`, `PinnedMtlsFactory.SpkiPinnedTrustManager`, and `PtySessionManager.java`.\n"
        "Back to [README.md](README.md#manual-pairing--setup) and [docs/INDEX.md](docs/INDEX.md).\n",
        encoding="utf-8",
    )
    (root / "SECURITY.md").write_text(
        "# Security\n\n"
        "Gates: `HostHardwareGuard.java`, `KernelArpMacGate.java`, `PinnedMtlsFactory.java`, "
        "`PinnedEcdhE2eeChannel.java`, `OidcTokenVerifier.java`, `PhoneDeviceGuard.java`.\n"
        "Contact placeholder: `owner@example.com`. Home dir example: `/home/user/.config`.\n"
        "See [docs/INDEX.md](docs/INDEX.md).\n",
        encoding="utf-8",
    )

    (root / "docs/brand").mkdir(parents=True, exist_ok=True)
    (root / "docs/brand/symbol-primary.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>\n", encoding="utf-8")
    (root / "docs/governance").mkdir(parents=True, exist_ok=True)
    (root / "docs/retrospectives").mkdir(parents=True, exist_ok=True)

    (root / "docs/INDEX.md").write_text(
        "# Documentation Index\n\n"
        "## Overview\n"
        "- [AGENTS.md](../AGENTS.md)\n"
        "- [README.md](../README.md#one-line-agentic-setup-prompt)\n"
        "- [ARCHITECTURE.md](../ARCHITECTURE.md)\n"
        "- [SECURITY.md](../SECURITY.md)\n"
        "- [ACTIVE_INVARIANTS.md](retrospectives/ACTIVE_INVARIANTS.md)\n"
        "- [canonical-facts.json](governance/canonical-facts.json)\n"
        "- [always-loaded-budget.json](governance/always-loaded-budget.json)\n"
        "- [ledger.jsonl](retrospectives/ledger.jsonl)\n"
        "- [symbol-primary.svg](brand/symbol-primary.svg)\n",
        encoding="utf-8",
    )

    (root / "docs/retrospectives/ledger.jsonl").write_text(
        json.dumps({"id": "RETRO-CARBON-16", "module": "scripts"}) + "\n",
        encoding="utf-8",
    )
    (root / "docs/retrospectives/ACTIVE_INVARIANTS.md").write_text(
        "<!-- DO NOT EDIT MANUALLY -->\n# Active Invariants\n- `RETRO-CARBON-16`: Staged 0600 manifest.\n",
        encoding="utf-8",
    )

    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "scripts/retro_ledger.py").write_text(
        "import sys\n"
        "if sys.argv[1:] in (['verify'], ['render', '--check']):\n"
        "    raise SystemExit(0)\n"
        "raise SystemExit(1)\n",
        encoding="utf-8",
    )

    budget_json = {
        "schema_version": "1.0",
        "token_estimator": {
            "bytes_per_token_divisor": 3.8,
            "disallow_minified_long_lines_over_bytes": 240,
        },
        "budgets": {
            "canonical_l0": {"path": "AGENTS.md", "max_bytes": 4096, "max_lines": 95, "max_estimated_tokens": 1080},
            "host_shims_l0": {"max_bytes_each": 384, "max_lines_each": 14, "files": list(cgg.PROSE_HOST_SHIMS)},
            "host_configs": {"max_bytes_each": 1024, "files": list(cgg.STRUCTURED_HOST_CONFIGS)},
            "effective_single_host_l0_max_bytes": 4480,
            "aggregate_all_governance_files_max_bytes": 12288,
            "l1_indexes": {
                "max_bytes_each": 2560,
                "files": ["llms.txt", "docs/INDEX.md", "docs/retrospectives/ACTIVE_INVARIANTS.md"],
            },
        },
    }
    (root / "docs/governance/always-loaded-budget.json").write_text(
        json.dumps(budget_json, indent=2) + "\n",
        encoding="utf-8",
    )

    facts_json = {
        "schema_version": "1.0",
        "release_version": "3.5.0",
        "android_package": "io.shafthq.chaosterm.android",
        "android_version_code": 12,
        "java_release": 17,
        "android_min_sdk": 29,
        "android_target_sdk": 35,
        "pbkdf2_default_iterations": 210000,
        "pbkdf2_min_iterations": 210000,
        "pbkdf2_max_iterations": 2000000,
        "scrollback_buffer_bytes": 2097152,
        "initial_tail_replay_bytes": 262144,
        "oidc_clock_skew_seconds": 30,
        "jwks_unknown_kid_cooldown_seconds": 30,
        "oauth_scopes": "openid email profile",
        "terminal_min_cols": 20,
        "terminal_max_cols": 240,
        "terminal_min_rows": 5,
        "terminal_max_rows": 200,
        "forbidden_git_globs": forbidden_globs,
        "security_component_map": {
            "GATE_0_HOST": "HostHardwareGuard",
            "GATE_1_LAN": "KernelArpMacGate",
            "GATE_2_MTLS": "PinnedMtlsFactory",
            "GATE_2_E2EE": "PinnedEcdhE2eeChannel",
            "GATE_3_SERVER_OIDC": "OidcTokenVerifier",
            "GATE_3_CLIENT_VAULT": "PhoneDeviceGuard",
            "PTY_MULTIPLEXER": "PtySessionManager",
        },
    }
    (root / "docs/governance/canonical-facts.json").write_text(
        json.dumps(facts_json, indent=2) + "\n",
        encoding="utf-8",
    )

    (root / "pom.xml").write_text(
        "<project><properties><maven.compiler.release>17</maven.compiler.release></properties></project>\n",
        encoding="utf-8",
    )
    (root / "android-app/src/main").mkdir(parents=True, exist_ok=True)
    (root / "android-app/src/main/AndroidManifest.xml").write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="io.shafthq.chaosterm.android" android:versionCode="12" android:versionName="3.5.0">'
        '<uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35"/></manifest>\n',
        encoding="utf-8",
    )

    core_pkg = root / "protocol-core/src/main/java/io/shafthq/chaosterm/core"
    srv_pkg = root / "chaos-server/src/main/java/io/shafthq/chaosterm/server"
    and_pkg = root / "android-app/src/main/java/io/shafthq/chaosterm/android"
    core_pkg.mkdir(parents=True, exist_ok=True)
    srv_pkg.mkdir(parents=True, exist_ok=True)
    and_pkg.mkdir(parents=True, exist_ok=True)

    (core_pkg / "LockHashEngine.java").write_text(
        "public class LockHashEngine { public static final int PBKDF2_ITERATIONS = 210_000; }\n",
        encoding="utf-8",
    )
    (core_pkg / "PinnedMtlsFactory.java").write_text(
        "public class PinnedMtlsFactory { static final class SpkiPinnedTrustManager {} }\n",
        encoding="utf-8",
    )
    (core_pkg / "PinnedEcdhE2eeChannel.java").write_text("public class PinnedEcdhE2eeChannel {}\n", encoding="utf-8")
    (core_pkg / "AnsiTerminalBuffer.java").write_text(
        "public class AnsiTerminalBuffer { public static final int MIN_TERMINAL_COLS = 20; "
        "public static final int MAX_TERMINAL_COLS = 240; public static final int MIN_TERMINAL_ROWS = 5; "
        "public static final int MAX_TERMINAL_ROWS = 200; }\n",
        encoding="utf-8",
    )
    (srv_pkg / "HostHardwareGuard.java").write_text("public class HostHardwareGuard {}\n", encoding="utf-8")
    (srv_pkg / "KernelArpMacGate.java").write_text("public class KernelArpMacGate {}\n", encoding="utf-8")
    (srv_pkg / "PtySessionManager.java").write_text(
        "public class PtySessionManager { public static final int SCROLLBACK_BUFFER_BYTES = 2 * 1024 * 1024; "
        "public static final int INITIAL_TAIL_REPLAY_BYTES = 256 * 1024; }\n",
        encoding="utf-8",
    )
    (srv_pkg / "OidcTokenVerifier.java").write_text(
        "public class OidcTokenVerifier { public static final long CLOCK_SKEW_SECONDS = 30L; "
        "private static final long UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS = 30L; }\n",
        encoding="utf-8",
    )
    (root / "chaos-server").mkdir(parents=True, exist_ok=True)
    (root / "chaos-server/pom.xml").write_text(
        "<project><manifestEntries><Implementation-Version>3.5.0</Implementation-Version></manifestEntries></project>\n",
        encoding="utf-8",
    )
    (srv_pkg / "ChaosDaemonMain.java").write_text(
        'public class ChaosDaemonMain { public static final String VERSION = "3.5.0"; }\n',
        encoding="utf-8",
    )
    (and_pkg / "DiagnosticRetrospectiveStore.java").write_text(
        'public class DiagnosticRetrospectiveStore { static final String FALLBACK_APP_VERSION_NAME = "3.5.0"; }\n',
        encoding="utf-8",
    )
    (and_pkg / "PhoneDeviceGuard.java").write_text("public class PhoneDeviceGuard {}\n", encoding="utf-8")
    (and_pkg / "OidcPkceAuthManager.java").write_text(
        'public class OidcPkceAuthManager { private static final String OAUTH_SCOPE = "openid email profile"; }\n',
        encoding="utf-8",
    )

    (root / ".github/workflows").mkdir(parents=True, exist_ok=True)
    (root / ".github/actions/setup-android-sdk").mkdir(parents=True, exist_ok=True)
    (root / ".github/actions/setup-android-sdk/action.yml").write_text(
        "name: Setup Android\nruns:\n  using: composite\n  steps:\n"
        "    - uses: android-actions/setup-android@be39fa834029ff78f1a44aa3bb0819b8fc2bd8fd\n",
        encoding="utf-8",
    )
    (root / ".github/workflows/ci.yml").write_text(
        "name: CI\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
        "      - uses: ./.github/actions/setup-android-sdk\n",
        encoding="utf-8",
    )


class CiGovernanceGateTests(unittest.TestCase):
    def test_valid_synthetic_repo_passes_all_gates_under_250ms(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            t0 = time.perf_counter()
            rc = cgg.main(["--repo-root", str(root), "--all"])
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertEqual(rc, 0)
            max_ms = 2000.0 if os.name == "nt" else 250.0
            self.assertLess(elapsed_ms, max_ms, f"Expected <{max_ms:.0f}ms execution, took {elapsed_ms:.1f}ms")

    def test_agent_parity_detects_hash_drift_missing_heading_and_missing_glob(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)

            (root / "AGENTS.md").write_text((root / "AGENTS.md").read_text(encoding="utf-8") + "\nExtra rule.\n", encoding="utf-8")
            errs = cgg.check_agent_parity(root)
            self.assertTrue(any("contract SHA mismatch" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / ".claude/settings.json").write_text('{"permissions":{"deny":["Read(*.p12)"]}}\n', encoding="utf-8")
            errs = cgg.check_agent_parity(root)
            self.assertTrue(any(".claude/settings.json" in e for e in errs), errs)

    def test_budget_detects_minified_long_line_and_oversized_shim(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / "CLAUDE.md").write_text((root / "CLAUDE.md").read_text(encoding="utf-8") + ("x" * 250) + "\n", encoding="utf-8")
            errs = cgg.check_budget(root)
            self.assertTrue(any("anti-minification cap" in e for e in errs), errs)

    def test_links_detects_broken_anchor_orphan_doc_ghost_symbol_and_fact_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / "docs/ORPHAN.md").write_text("# Orphan\n", encoding="utf-8")
            (root / "SECURITY.md").write_text(
                "# Security\nBroken [link](README.md#missing-anchor), ghost `L2ArpMacGate`, missing `GhostThing.java`.\n",
                encoding="utf-8",
            )
            (root / "protocol-core/src/main/java/io/shafthq/chaosterm/core/LockHashEngine.java").write_text(
                "public class LockHashEngine { public static final int PBKDF2_ITERATIONS = 100_000; }\n",
                encoding="utf-8",
            )
            errs = cgg.check_links(root)
            self.assertTrue(any("ORPHAN.md" in e for e in errs), errs)
            self.assertTrue(any("missing-anchor" in e for e in errs), errs)
            self.assertTrue(any("L2ArpMacGate" in e for e in errs), errs)
            self.assertTrue(any("GhostThing.java" in e for e in errs), errs)
            self.assertTrue(any("PBKDF2_ITERATIONS" in e for e in errs), errs)

    def test_hygiene_detects_unpinned_action_reverse_oauth_salted_denylist_and_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)

            # Construct synthetic payloads at runtime so this test file itself stays 100% clean under hygiene scan
            synthetic_banned_marker = "syntheticbannedbrand42"
            extra_digest = frozenset({cgg.hash_denylist_token(synthetic_banned_marker)})
            synth_email = "leak" + "@" + "personalmail.io"
            synth_home = "/" + "home" + "/realperson/.ssh"
            synth_rev_scheme = "com.exampleoidc.apps." + "123456789012-abcdef1234567890"

            (root / ".github/workflows/ci.yml").write_text(
                "name: Bad\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            (root / "android-app/src/main/AndroidManifest.xml").write_text(
                '<manifest package="io.shafthq.chaosterm.android">'
                f'<data android:scheme="{synth_rev_scheme}" />'
                f"<!-- {synthetic_banned_marker} {synth_email} {synth_home} -->"
                "</manifest>\n",
                encoding="utf-8",
            )
            (root / "leaked.p12").write_bytes(b"\xfe\xed\xfe\xed\x00\x00\x00\x02")

            errs = cgg.check_hygiene(root, extra_denylist_digests=extra_digest)
            self.assertTrue(any("unpinned GitHub Action" in e for e in errs), errs)
            self.assertTrue(any("Reverse-DNS OIDC OAuth" in e for e in errs), errs)
            self.assertTrue(any("matched salted SHA-256" in e for e in errs), errs)
            self.assertTrue(any("Non-placeholder email" in e for e in errs), errs)
            self.assertTrue(any("/home/<username>" in e for e in errs), errs)
            self.assertTrue(any("leaked.p12" in e for e in errs), errs)

    def test_archive_purity_gate_passes_clean_and_rejects_secrets_or_axml_oauth(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            clean_jar = tmp / "clean-daemon.jar"
            with zipfile.ZipFile(clean_jar, "w") as zf:
                zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
                zf.writestr("io/shafthq/chaosterm/server/ChaosDaemonMain.class", b"\xca\xfe\xba\xbe")
            self.assertEqual(cgg.check_archive(clean_jar), [])

            dirty_apk = tmp / "dirty.apk"
            with zipfile.ZipFile(dirty_apk, "w") as zf:
                zf.writestr("assets/certs/android-client-mtls.p12", b"secret")
                zf.writestr("assets/chaosterm-lock.properties", "CLIENT_KEYSTORE_PASSWORD=abc\n")
                axml_leak = ("com.exampleoidc.apps." + "987654321098-zyxwvut987654321").encode("utf-16le")
                zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + axml_leak)

            errs = cgg.check_archive(dirty_apk)
            self.assertEqual(len(errs), 3, errs)

    def test_hygiene_blocks_android_api29_forbidden_stdlib_and_personal_media_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            and_dir = root / "android-app/src/main/java/io/shafthq/chaosterm/android"
            core_dir = root / "protocol-core/src/main/java/io/shafthq/chaosterm/core"
            srv_dir = root / "chaos-server/src/main/java/io/shafthq/chaosterm/server"
            docs_dir = root / "docs"
            for d in (and_dir, core_dir, srv_dir, docs_dir):
                d.mkdir(parents=True, exist_ok=True)

            (and_dir / "BadApi.java").write_text(
                "// Files.readString() in a comment is ignored\n"
                'class BadApi { String f(String x) { String u = "https://x"; '
                'return x.isBlank() ? u : List.of("a").get(0); } }\n',
                encoding="utf-8",
            )
            (core_dir / "BadCore.java").write_text(
                "class BadCore { String g(String x) { return x.stripTrailing(); } }\n",
                encoding="utf-8",
            )
            (srv_dir / "ServerOk.java").write_text(
                'class ServerOk { boolean ok(String x) { return x.isBlank() && List.of("ok").size() == 1; } }\n',
                encoding="utf-8",
            )
            synth_media = "/" + "media" + "/jdoe/Data/repo"
            (docs_dir / "note.md").write_text(
                f"bad={synth_media}\n" "good=/media/dev/workspace\n",
                encoding="utf-8",
            )

            prelisted = [
                "android-app/src/main/java/io/shafthq/chaosterm/android/BadApi.java",
                "protocol-core/src/main/java/io/shafthq/chaosterm/core/BadCore.java",
                "chaos-server/src/main/java/io/shafthq/chaosterm/server/ServerOk.java",
                "docs/note.md",
            ]
            errs = cgg.check_hygiene(root, prelisted_files=prelisted)
            self.assertEqual(len(errs), 4, errs)
            self.assertTrue(any("BadApi.java:2" in e and ".isBlank" in e for e in errs), errs)
            self.assertTrue(any("BadApi.java:2" in e and "List.of" in e for e in errs), errs)
            self.assertTrue(any("BadCore.java:1" in e and ".stripTrailing" in e for e in errs), errs)
            self.assertTrue(any("note.md:1" in e and "/media/<username>" in e for e in errs), errs)

    def test_live_repository_hygiene_gate_passes(self) -> None:
        errs = cgg.check_hygiene(REPO_ROOT)
        self.assertEqual(errs, [], f"Live repository hygiene errors: {errs}")

    def test_hygiene_blocks_android_api29_icu_u_flags_and_allows_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            and_dir = root / "android-app/src/main/java/io/shafthq/chaosterm/android"
            core_dir = root / "protocol-core/src/main/java/io/shafthq/chaosterm/core"
            srv_dir = root / "chaos-server/src/main/java/io/shafthq/chaosterm/server"
            for d in (and_dir, core_dir, srv_dir):
                d.mkdir(parents=True, exist_ok=True)

            (and_dir / "BadIcu.java").write_text(
                "// Android API 29 bans (?U), (?iU), and Pattern.UNICODE_CHARACTER_CLASS\n"
                "/* (?sU) Pattern.UNICODE_CHARACTER_CLASS */\n"
                'class BadIcu { String doc = "Pattern.UNICODE_CHARACTER_CLASS in text";\n'
                '  String a = "\\\\(?U)";\n'
                '  String b = "(?:USER)(?<U>x)";\n'
                '  String c = "(?U)\\\\s+";\n'
                '  String d = "(?iU)foo";\n'
                '  String e = "bar\\\\\\\\(?sU)";\n'
                '  String f = "(?U:abc)";\n'
                '  String g = """\n'
                "    (?imU)\n"
                '    """;\n'
                "  int h = Pattern.UNICODE_CHARACTER_CLASS;\n"
                "}\n",
                encoding="utf-8",
            )
            (core_dir / "BadCoreIcu.java").write_text(
                "import static java.util.regex.Pattern.UNICODE_CHARACTER_CLASS;\n"
                'class BadCoreIcu { String p = "(?sU)"; }\n',
                encoding="utf-8",
            )
            (srv_dir / "ServerIcuOk.java").write_text(
                'class ServerIcuOk { String p = "(?U)"; int f = Pattern.UNICODE_CHARACTER_CLASS; }\n',
                encoding="utf-8",
            )

            prelisted = [
                "android-app/src/main/java/io/shafthq/chaosterm/android/BadIcu.java",
                "protocol-core/src/main/java/io/shafthq/chaosterm/core/BadCoreIcu.java",
                "chaos-server/src/main/java/io/shafthq/chaosterm/server/ServerIcuOk.java",
            ]
            errs = cgg.check_hygiene(root, prelisted_files=prelisted)
            self.assertEqual(len(errs), 8, errs)
            for needle in (
                ("BadIcu.java:6", "(?U)"),
                ("BadIcu.java:7", "(?iU)"),
                ("BadIcu.java:8", "(?sU)"),
                ("BadIcu.java:9", "(?U:"),
                ("BadIcu.java:11", "(?imU)"),
                ("BadIcu.java:13", "Pattern.UNICODE_CHARACTER_CLASS"),
                ("BadCoreIcu.java:1", "Pattern.UNICODE_CHARACTER_CLASS"),
                ("BadCoreIcu.java:2", "(?sU)"),
            ):
                self.assertTrue(any(needle[0] in e and needle[1] in e for e in errs), (needle, errs))

    def test_hygiene_blocks_sleep_in_java_and_python_tests_without_comment_false_positives(self) -> None:
        j_sleep = "Thread" + ".sleep"
        p_sleep = "time" + ".sleep"
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            srv_test = root / "chaos-server/src/test/java/io/shafthq/chaosterm/server"
            and_test = root / "android-app/src/test/java/io/shafthq/chaosterm/android"
            srv_main = root / "chaos-server/src/main/java/io/shafthq/chaosterm/server"
            scripts_dir = root / "scripts"
            for d in (srv_test, and_test, srv_main, scripts_dir):
                d.mkdir(parents=True, exist_ok=True)

            (srv_test / "BadSleepTest.java").write_text(
                f"// {j_sleep}(10);\n"
                f"/* {j_sleep}(20); */\n"
                f'class BadSleepTest {{ String s = "{j_sleep}(30)";\n'
                f"  void f() throws Exception {{ {j_sleep}(5); }}\n"
                "  void g() throws Exception { Thread/*x*/.sleep(1); } }\n",
                encoding="utf-8",
            )
            (and_test / "TestHelperSleep.java").write_text(
                f"class TestHelperSleep {{ void h() throws Exception {{ java.lang.{j_sleep}(2); }} }}\n",
                encoding="utf-8",
            )
            (srv_main / "MainSleepOk.java").write_text(
                f"class MainSleepOk {{ void ok() throws Exception {{ {j_sleep}(1); }} }}\n",
                encoding="utf-8",
            )
            (scripts_dir / "test_bad_sleep.py").write_text(
                f"# {p_sleep}(1)\n"
                f'"""{p_sleep}(2)"""\n'
                "import time as t\n"
                "from time import sleep as snooze\n"
                f'S = "{p_sleep}(3)"\n'
                f"{p_sleep}(0.01)\n"
                "t.sleep(0.01)\n"
                "snooze(0.01)\n",
                encoding="utf-8",
            )
            (scripts_dir / "test_syntax_bad.py").write_text("def broken(:\n", encoding="utf-8")
            (scripts_dir / "non_test_helper.py").write_text(f"import time\n{p_sleep}(0.01)\n", encoding="utf-8")

            prelisted = [
                "chaos-server/src/test/java/io/shafthq/chaosterm/server/BadSleepTest.java",
                "android-app/src/test/java/io/shafthq/chaosterm/android/TestHelperSleep.java",
                "chaos-server/src/main/java/io/shafthq/chaosterm/server/MainSleepOk.java",
                "scripts/test_bad_sleep.py",
                "scripts/test_syntax_bad.py",
                "scripts/non_test_helper.py",
            ]
            errs = cgg.check_hygiene(root, prelisted_files=prelisted)
            self.assertEqual(len(errs), 7, errs)
            for needle in (
                "BadSleepTest.java:4",
                "BadSleepTest.java:5",
                "TestHelperSleep.java:1",
                "test_bad_sleep.py:6",
                "test_bad_sleep.py:7",
                "test_bad_sleep.py:8",
                "test_syntax_bad.py:1",
            ):
                self.assertTrue(any(needle in e for e in errs), (needle, errs))

    def test_cr_crlf_and_unicode_sep_alignment_in_parity_toml_and_hygiene(self) -> None:
        self.assertEqual(cgg._split_lines_lf("a\r\nb\rc\nd\u2028e\x85f\fg\vh"), ["a", "b", "c", "d\u2028e\x85f\fg\vh"])
        orig_toml = cgg.tomllib
        try:
            cgg.tomllib = None  # type: ignore[assignment]
            parsed = cgg._parse_toml_text('project_doc = "AGENTS.md"\r# note\r\nprotected_globs = ["*.p12"]\r\n')
            self.assertEqual(parsed["project_doc"], "AGENTS.md")
            self.assertEqual(parsed["protected_globs"], ["*.p12"])
        finally:
            cgg.tomllib = orig_toml

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            for rel in ("AGENTS.md", "CLAUDE.md", "llms.txt"):
                p = root / rel
                raw = p.read_text(encoding="utf-8")
                sep = "\r\n" if rel != "CLAUDE.md" else "\r"
                p.write_bytes(raw.replace("\n", sep).encode("utf-8"))
            self.assertEqual(cgg.check_agent_parity(root), [])

            agents = root / "AGENTS.md"
            spoof = agents.read_text(encoding="utf-8").replace(
                "## Canonical Commands", "Prefix\u2028## Canonical Commands", 1
            )
            agents.write_text(spoof, encoding="utf-8")
            errs = cgg.check_agent_parity(root)
            self.assertTrue(any("Canonical Commands" in e for e in errs), errs)

            wf = root / ".github/workflows/ci.yml"
            wf.write_bytes(
                b"name: CI\r\njobs:\r  b:\r\n    # line4\xe2\x80\xa8note\r\n"
                b"    steps:\r\n      - uses: actions/checkout@v4\r\n"
            )
            hy_errs = cgg.check_hygiene(root, prelisted_files=[])
            self.assertTrue(any("ci.yml:6" in e and "unpinned GitHub Action" in e for e in hy_errs), hy_errs)

    def test_dependabot_grouped_weekly_and_cyclonedx_plugin_management_parity(self) -> None:
        dep_yml = (REPO_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        self.assertIn('package-ecosystem: "maven"', dep_yml)
        self.assertIn('package-ecosystem: "github-actions"', dep_yml)
        self.assertEqual(dep_yml.count('interval: "weekly"'), 2)
        self.assertEqual(dep_yml.count("groups:"), 2)
        self.assertIn("maven-dependencies:", dep_yml)
        self.assertIn("github-actions:", dep_yml)

        for wf_name in ("release.yml", "security-audit.yml"):
            wf_txt = (REPO_ROOT / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
            self.assertIn("org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom", wf_txt)
            self.assertNotIn("org.cyclonedx:cyclonedx-maven-plugin:2.9.3:", wf_txt)

    def test_codeql_suppressions_parity_detects_missing_doc_or_symbol_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / ".github/workflows/security-audit.yml").write_text(
                "name: Audit\n# docs/governance/codeql-suppressions.json\n",
                encoding="utf-8",
            )
            (root / "SECURITY.md").write_text(
                (root / "SECURITY.md").read_text(encoding="utf-8")
                + "\n## Delegated Alert Dismissal\n"
                + "#80 java/potentially-weak-cryptographic-algorithm "
                + "chaos-server/src/main/java/io/shafthq/chaosterm/server/HostHardwareGuard.java\n",
                encoding="utf-8",
            )
            sup_doc = {
                "schema_version": "1.0",
                "suppressions": [
                    {
                        "alert_number": 80,
                        "rule_id": "java/potentially-weak-cryptographic-algorithm",
                        "path": "chaos-server/src/main/java/io/shafthq/chaosterm/server/HostHardwareGuard.java",
                        "symbol": "HostHardwareGuard",
                    }
                ],
            }
            (root / "docs/governance/codeql-suppressions.json").write_text(
                json.dumps(sup_doc, indent=2) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(cgg._check_codeql_suppressions_parity(root), [])

            # Symbol drift fails
            sup_doc["suppressions"][0]["symbol"] = "DeletedMethodName"
            (root / "docs/governance/codeql-suppressions.json").write_text(
                json.dumps(sup_doc, indent=2) + "\n",
                encoding="utf-8",
            )
            errs = cgg._check_codeql_suppressions_parity(root)
            self.assertTrue(any("DeletedMethodName" in e for e in errs), errs)

    def test_version_parity_fails_closed_on_any_single_file_mismatch(self) -> None:
        mutations: list[tuple[str, str, str, str]] = [
            (
                "android-app/src/main/AndroidManifest.xml",
                'android:versionName="3.5.0"',
                'android:versionName="3.4.9"',
                "versionName",
            ),
            (
                "android-app/src/main/AndroidManifest.xml",
                'android:versionCode="12"',
                'android:versionCode="11"',
                "versionCode",
            ),
            (
                "chaos-server/pom.xml",
                "<Implementation-Version>3.5.0</Implementation-Version>",
                "<Implementation-Version>3.4.9</Implementation-Version>",
                "Implementation-Version",
            ),
            (
                "chaos-server/src/main/java/io/shafthq/chaosterm/server/ChaosDaemonMain.java",
                'VERSION = "3.5.0"',
                'VERSION = "3.4.9"',
                "ChaosDaemonMain.VERSION",
            ),
            (
                "chaos-server/src/main/java/io/shafthq/chaosterm/server/ChaosDaemonMain.java",
                'public static final String VERSION = "3.5.0";',
                "",
                "ChaosDaemonMain.VERSION",
            ),
            (
                "android-app/src/main/java/io/shafthq/chaosterm/android/DiagnosticRetrospectiveStore.java",
                'FALLBACK_APP_VERSION_NAME = "3.5.0"',
                'FALLBACK_APP_VERSION_NAME = "3.4.9"',
                "FALLBACK_APP_VERSION_NAME",
            ),
            (
                "AGENTS.md",
                "`v3.5.0`",
                "`v3.4.9`",
                "AGENTS.md release_version",
            ),
            (
                "AGENTS.md",
                "`versionCode=12`",
                "`versionCode=11`",
                "AGENTS.md versionCode",
            ),
            (
                "ARCHITECTURE.md",
                "release `3.5.0`",
                "release `3.4.9`",
                "ARCHITECTURE.md release_version",
            ),
            (
                "ARCHITECTURE.md",
                "`versionCode=12`",
                "`versionCode=11`",
                "ARCHITECTURE.md versionCode",
            ),
        ]
        for rel_path, old, new, expected_substring in mutations:
            with self.subTest(rel_path=rel_path, old=old, new=new):
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    _seed_valid_synthetic_repo(root)
                    target = root / rel_path
                    original = target.read_text(encoding="utf-8")
                    self.assertIn(old, original)
                    target.write_text(original.replace(old, new, 1), encoding="utf-8")
                    errs = cgg._check_canonical_facts_parity(root)
                    self.assertTrue(
                        any(expected_substring in e for e in errs),
                        f"Expected mismatch containing {expected_substring!r} for {rel_path}, got {errs}",
                    )

    def test_version_parity_rejects_invalid_facts_missing_files_spoofed_comments_and_ignores_unrelated_semvers(
        self,
    ) -> None:
        # (a) Invalid canonical-facts.json values ("", 0, True) fail closed
        for field, bad_val, expected_msg in (
            ("release_version", "", "release_version"),
            ("android_version_code", 0, "android_version_code"),
            ("android_version_code", True, "android_version_code"),
        ):
            with self.subTest(case="invalid_fact", field=field, bad_val=bad_val):
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    _seed_valid_synthetic_repo(root)
                    facts_path = root / "docs/governance/canonical-facts.json"
                    facts = json.loads(facts_path.read_text(encoding="utf-8"))
                    facts[field] = bad_val
                    facts_path.write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
                    errs = cgg._check_canonical_facts_parity(root)
                    self.assertTrue(any(expected_msg in e for e in errs), errs)

        # (b) Deleting any of the 7 non-facts version-surface files (incl. root pom.xml) fails closed
        for rel_path in (
            "pom.xml",
            "android-app/src/main/AndroidManifest.xml",
            "chaos-server/pom.xml",
            "chaos-server/src/main/java/io/shafthq/chaosterm/server/ChaosDaemonMain.java",
            "android-app/src/main/java/io/shafthq/chaosterm/android/DiagnosticRetrospectiveStore.java",
            "AGENTS.md",
            "ARCHITECTURE.md",
        ):
            with self.subTest(case="missing_file", rel_path=rel_path):
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    _seed_valid_synthetic_repo(root)
                    (root / rel_path).unlink()
                    errs = cgg._check_canonical_facts_parity(root)
                    self.assertTrue(any(rel_path in e for e in errs), errs)

        # (c) Spoofed comments cannot hide drifted live versions
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / "chaos-server/src/main/java/io/shafthq/chaosterm/server/ChaosDaemonMain.java").write_text(
                '// public static final String VERSION = "3.5.0";\n'
                'public class ChaosDaemonMain { public static final String VERSION = "3.4.9"; }\n',
                encoding="utf-8",
            )
            (root / "chaos-server/pom.xml").write_text(
                "<project><manifestEntries>"
                "<!-- <Implementation-Version>3.5.0</Implementation-Version> -->"
                "<Implementation-Version>3.4.9</Implementation-Version>"
                "</manifestEntries></project>\n",
                encoding="utf-8",
            )
            agents_path = root / "AGENTS.md"
            agents_path.write_text(
                agents_path.read_text(encoding="utf-8").replace("`v3.5.0`", "<!-- `v3.5.0` -->`v3.4.9`", 1),
                encoding="utf-8",
            )
            errs = cgg._check_canonical_facts_parity(root)
            self.assertTrue(any("ChaosDaemonMain.VERSION" in e for e in errs), errs)
            self.assertTrue(any("Implementation-Version" in e for e in errs), errs)
            self.assertTrue(any("AGENTS.md release_version" in e for e in errs), errs)

        # (d) Unrelated semvers outside canonical sections/comments do NOT break valid parity
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            agents_path = root / "AGENTS.md"
            agents_path.write_text(
                agents_path.read_text(encoding="utf-8") + "\n<!-- `v3.0.0` -->\nLegacy note `v3.1.0`.\n",
                encoding="utf-8",
            )
            arch_path = root / "ARCHITECTURE.md"
            arch_path.write_text(
                arch_path.read_text(encoding="utf-8")
                + "\n## 2. Historical Notes\nWire format since release `3.1.0` (`versionCode=9`).\n",
                encoding="utf-8",
            )
            self.assertEqual(cgg._check_canonical_facts_parity(root), [])

        # (e) Conflicting duplicate version entries inside canonical section fail closed
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            agents_path = root / "AGENTS.md"
            agents_path.write_text(
                agents_path.read_text(encoding="utf-8").replace(
                    "`v3.5.0`", "`v3.5.0` (`v3.4.9`)", 1
                ),
                encoding="utf-8",
            )
            errs = cgg._check_canonical_facts_parity(root)
            self.assertTrue(any("conflicting duplicate" in e for e in errs), errs)

        # (f) Padded release_version whitespace fails closed
        for padded in (" 3.5.0", "3.5.0 ", " 3.5.0\n"):
            with self.subTest(case="padded_release_version", padded=padded):
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    _seed_valid_synthetic_repo(root)
                    facts_path = root / "docs/governance/canonical-facts.json"
                    facts = json.loads(facts_path.read_text(encoding="utf-8"))
                    facts["release_version"] = padded
                    facts_path.write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
                    errs = cgg._check_canonical_facts_parity(root)
                    self.assertTrue(any("release_version" in e and "whitespace" in e for e in errs), errs)

        # (g) AndroidManifest raw XML parse (commented-out or duplicate/missing <uses-sdk> rejected)
        for case, bad_manifest in (
            (
                "duplicate_uses_sdk",
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                'package="io.shafthq.chaosterm.android" android:versionCode="12" android:versionName="3.5.0">'
                '<uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35"/>'
                '<uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35"/></manifest>\n',
            ),
            (
                "missing_uses_sdk",
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                'package="io.shafthq.chaosterm.android" android:versionCode="12" android:versionName="3.5.0">'
                '</manifest>\n',
            ),
            (
                "invalid_xml_comment_double_dash",
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                'package="io.shafthq.chaosterm.android" android:versionCode="12" android:versionName="3.5.0">'
                '<!-- bad -- comment -->'
                '<uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35"/></manifest>\n',
            ),
        ):
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    _seed_valid_synthetic_repo(root)
                    (root / "android-app/src/main/AndroidManifest.xml").write_text(bad_manifest, encoding="utf-8")
                    errs = cgg._check_canonical_facts_parity(root)
                    if case == "invalid_xml_comment_double_dash":
                        self.assertTrue(any("invalid XML" in e for e in errs), errs)
                    else:
                        self.assertTrue(any("exactly one <uses-sdk>" in e for e in errs), errs)

        # (h) Single-pass markdown fence/HTML-comment lexer, exact heading match, duplicate section rejection
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            agents_path = root / "AGENTS.md"
            agents_txt = agents_path.read_text(encoding="utf-8")
            # Fence inside HTML comment must NOT swallow subsequent real version text
            agents_path.write_text(
                agents_txt.replace(
                    "`v3.5.0`",
                    "<!--\n```\n-->\n`v3.4.9`",
                    1,
                ),
                encoding="utf-8",
            )
            errs = cgg._check_canonical_facts_parity(root)
            self.assertTrue(any("AGENTS.md release_version" in e and "3.4.9" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            agents_path = root / "AGENTS.md"
            agents_txt = agents_path.read_text(encoding="utf-8")
            # HTML comment inside fenced code block must NOT swallow following real heading/version
            agents_path.write_text(
                "```md\n<!--\n```\n" + agents_txt.replace("`v3.5.0`", "`v3.4.9`", 1),
                encoding="utf-8",
            )
            errs = cgg._check_canonical_facts_parity(root)
            self.assertTrue(any("AGENTS.md release_version" in e and "3.4.9" in e for e in errs), errs)

        for abrupt_comment in ("<!-->", "<!--->"):
            with self.subTest(case="abrupt_empty_html_comment", comment=abrupt_comment):
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    _seed_valid_synthetic_repo(root)
                    agents_path = root / "AGENTS.md"
                    agents_txt = agents_path.read_text(encoding="utf-8")
                    agents_path.write_text(
                        agents_txt.replace(
                            "`v3.5.0`",
                            f"`v3.5.0` {abrupt_comment} `v3.4.9` -->",
                            1,
                        ),
                        encoding="utf-8",
                    )
                    errs = cgg._check_canonical_facts_parity(root)
                    self.assertTrue(any("conflicting duplicate" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            agents_path = root / "AGENTS.md"
            agents_txt = agents_path.read_text(encoding="utf-8")
            # Prefix-only heading must NOT match exact heading requirement
            agents_path.write_text(
                agents_txt.replace("## Identity & Naming Bridge", "## Identity & Naming Bridge Extra", 1),
                encoding="utf-8",
            )
            errs = cgg._check_canonical_facts_parity(root)
            self.assertTrue(any("missing `## Identity & Naming Bridge`" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            agents_path = root / "AGENTS.md"
            agents_txt = agents_path.read_text(encoding="utf-8")
            # Duplicate canonical heading fails closed
            agents_path.write_text(
                agents_txt + "\n## Identity & Naming Bridge\n`v3.5.0` `versionCode=12`\n",
                encoding="utf-8",
            )
            errs = cgg._check_canonical_facts_parity(root)
            self.assertTrue(any("duplicate heading" in e for e in errs), errs)

        # (i) <Implementation-Version> outside <manifestEntries> fails closed
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / "chaos-server/pom.xml").write_text(
                "<project><Implementation-Version>3.5.0</Implementation-Version></project>\n",
                encoding="utf-8",
            )
            errs = cgg._check_canonical_facts_parity(root)
            self.assertTrue(any("Implementation-Version" in e and "None" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / "chaos-server/pom.xml").write_text(
                "<project><Implementation-Version>3.5.0</Implementation-Version>"
                "<manifestEntries><Implementation-Version>3.4.9</Implementation-Version></manifestEntries></project>\n",
                encoding="utf-8",
            )
            errs = cgg._check_canonical_facts_parity(root)
            self.assertTrue(any("Implementation-Version" in e and "3.4.9" in e for e in errs), errs)

        # (j) Root pom.xml <maven.compiler.release> parsed via ET (namespace-aware & rejects comments/drift/bad XML)
        for case, bad_pom, expected in (
            (
                "commented_out",
                '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                '<!-- <properties><maven.compiler.release>17</maven.compiler.release></properties> -->'
                '</project>\n',
                "None",
            ),
            (
                "wrong_release_ns",
                '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                '<properties><maven.compiler.release>21</maven.compiler.release></properties>'
                '</project>\n',
                "21",
            ),
            (
                "invalid_xml",
                "<project><properties><maven.compiler.release>17</properties></project>\n",
                "invalid XML",
            ),
        ):
            with self.subTest(case=f"root_pom_{case}"):
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    _seed_valid_synthetic_repo(root)
                    (root / "pom.xml").write_text(bad_pom, encoding="utf-8")
                    errs = cgg._check_canonical_facts_parity(root)
                    self.assertTrue(any(expected in e for e in errs), errs)

        # (k) Java text blocks blanked before VERSION / FALLBACK_APP_VERSION_NAME extraction
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / "chaos-server/src/main/java/io/shafthq/chaosterm/server/ChaosDaemonMain.java").write_text(
                'public class ChaosDaemonMain {\n'
                '    String doc = """\n'
                '        public static final String VERSION = "3.5.0";\n'
                '        """;\n'
                '    public static final String VERSION = "3.4.9";\n'
                '}\n',
                encoding="utf-8",
            )
            (root / "android-app/src/main/java/io/shafthq/chaosterm/android/DiagnosticRetrospectiveStore.java").write_text(
                'public class DiagnosticRetrospectiveStore {\n'
                '    String doc = """\n'
                '        \\"\\"\\"\n'
                '        static final String FALLBACK_APP_VERSION_NAME = "3.5.0";\n'
                '        """;\n'
                '    static final String FALLBACK_APP_VERSION_NAME = "3.4.9";\n'
                '}\n',
                encoding="utf-8",
            )
            errs = cgg._check_canonical_facts_parity(root)
            self.assertTrue(any("ChaosDaemonMain.VERSION" in e and "3.4.9" in e for e in errs), errs)
            self.assertTrue(any("FALLBACK_APP_VERSION_NAME" in e and "3.4.9" in e for e in errs), errs)

    def test_markdown_cr_crlf_unicode_sep_and_pom_profile_plugin_management_skip(self) -> None:
        # CR/CRLF normalized identically to _lex_markdown; Unicode separators do not split headings/lines.
        cr_md = "Intro\r`v3.5.0`\r\n## Target Section\r\nLine A [ok](doc.md)\rLine B\r\n## Next\r\nTail\r\n"
        self.assertEqual(cgg._extract_markdown_intro(cr_md), "Intro\n`v3.5.0`")
        self.assertEqual(cgg._extract_markdown_intro("NoHeading\rLine2\r\n"), "NoHeading\nLine2\n")
        self.assertEqual(
            cgg._extract_markdown_section(cr_md, "## Target Section"),
            "## Target Section\nLine A [ok](doc.md)\nLine B",
        )
        self.assertIn("target-section", cgg.compute_gfm_anchors(cr_md))
        self.assertEqual(cgg._extract_markdown_links(cr_md), [(4, "doc.md")])

        # Budget line counting ignores \x0b/\x0c/\x1c-\x1e and does not overcount a trailing newline.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            budget_path = root / "docs/governance/always-loaded-budget.json"
            budget = json.loads(budget_path.read_text(encoding="utf-8"))
            budget["budgets"]["host_shims_l0"]["files"] = ["CLAUDE.md"]
            budget["budgets"]["host_shims_l0"]["max_lines_each"] = 2
            budget_path.write_text(json.dumps(budget, indent=2) + "\n", encoding="utf-8")
            (root / "CLAUDE.md").write_bytes(b"line1\x0bpart\x0cpart\x1cpart\x1dpart\x1epart\nline2\n")
            self.assertEqual(cgg.check_budget(root), [])
            (root / "CLAUDE.md").write_bytes(b"line1\nline2\nline3\n")
            self.assertTrue(any("line count 3 exceeds max_lines_each 2" in e for e in cgg.check_budget(root)))

        for sep in ("\u2028", "\x85", "\f", "\v"):
            with self.subTest(sep=repr(sep)):
                spoof = f"Prefix{sep}## Target Section\nBody\n"
                self.assertIsNone(cgg._extract_markdown_section(spoof, "## Target Section"))
                self.assertNotIn("target-section", cgg.compute_gfm_anchors(spoof))
                link_md = f"L1{sep}[x](a.md)\n[y](b.md)\n"
                self.assertEqual(cgg._extract_markdown_links(link_md), [(1, "a.md"), (2, "b.md")])

        # <profile> and <pluginManagement> <manifestEntries><Implementation-Version> are skipped.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)
            (root / "chaos-server/pom.xml").write_text(
                '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                "<profiles><profile><build><plugins><plugin><configuration><archive>"
                "<manifestEntries><Implementation-Version>9.9.9</Implementation-Version></manifestEntries>"
                "</archive></configuration></plugin></plugins></build></profile></profiles>"
                "<build><pluginManagement><plugins><plugin><configuration><archive>"
                "<manifestEntries><Implementation-Version>8.8.8</Implementation-Version></manifestEntries>"
                "</archive></configuration></plugin></plugins></pluginManagement>"
                "<plugins><plugin><configuration><archive>"
                "<manifestEntries><Implementation-Version>3.5.0</Implementation-Version></manifestEntries>"
                "</archive></configuration></plugin></plugins></build></project>\n",
                encoding="utf-8",
            )
            self.assertEqual(cgg._check_canonical_facts_parity(root), [])

            # If only <profile>/<pluginManagement> declares Implementation-Version, fail closed.
            (root / "chaos-server/pom.xml").write_text(
                "<project>"
                "<profiles><profile><manifestEntries>"
                "<Implementation-Version>3.5.0</Implementation-Version>"
                "</manifestEntries></profile></profiles>"
                "<build><pluginManagement><manifestEntries>"
                "<Implementation-Version>3.5.0</Implementation-Version>"
                "</manifestEntries></pluginManagement></build>"
                "</project>\n",
                encoding="utf-8",
            )
            errs = cgg._check_canonical_facts_parity(root)
            self.assertTrue(any("Implementation-Version" in e and "None" in e for e in errs), errs)



class Swimlane4BProvisioningAndAutostartTests(unittest.TestCase):
    def test_fingerprint_refuses_silent_placeholder_and_supports_route_metric_and_darwin_arp(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "Refusing to silently seal a placeholder identity"):
            env_backup = {k: os.environ.pop(k, None) for k in ("CHAOSTERM_OWNER_EMAIL", "CHAOSTERM_OWNER_OIDC_SUB")}
            try:
                rpf.resolve_oidc_identity_inputs(
                    oidc_email_arg=None,
                    oidc_sub_arg=None,
                    reuse_identity_from=None,
                    test_placeholder_identity=False,
                    non_interactive=True,
                )
            finally:
                for k, val in env_backup.items():
                    if val is not None:
                        os.environ[k] = val

        email, sub, reused = rpf.resolve_oidc_identity_inputs(
            oidc_email_arg=None,
            oidc_sub_arg=None,
            reuse_identity_from=None,
            test_placeholder_identity=True,
            non_interactive=True,
        )
        self.assertEqual(email, "owner@example.com")
        self.assertEqual(sub, "100000000000000000000")
        self.assertIsNone(reused)

        sample_route = (
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
            "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
            "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        )
        self.assertEqual(rpf._linux_default_route_iface(sample_route), "eth0")

        self.assertEqual(len(rpf.VIRTUAL_IFACE_PREFIXES), 18)
        darwin_arp = "? (192.168.1.55) at 24:fc:e5:a:b:c on en0 ifscope [ethernet]\n"
        parsed = rpf.parse_darwin_arp(darwin_arp, host_iface="en0")
        self.assertEqual(parsed["192.168.1.55"], ("24:fc:e5:0a:0b:0c", "en0", "REACHABLE"))

    def test_provision_keystore_safeguard_x509_validation_properties_escaping_and_600k_pbkdf2(self) -> None:
        with self.assertRaises(ValueError):
            pal.validate_x509_common_name("bad, OU=Injected")
        with self.assertRaises(ValueError):
            pal.validate_and_normalize_san_spec("dns:bad\n[injected]")
        norm_san, ossl_san = pal.validate_and_normalize_san_spec("ip:192.168.1.10,dns:chaos-terminal.local")
        self.assertEqual(norm_san, "ip:192.168.1.10,dns:chaos-terminal.local")
        self.assertIn("IP:192.168.1.10,DNS:chaos-terminal.local", ossl_san)

        props_txt = pal.format_java_properties(
            "Header",
            {"LEADING_SPACE": "  hello\tworld", "ESCAPED": "\\u0041\n"},
        )
        self.assertIn("LEADING_SPACE=\\  hello\\tworld", props_txt)
        self.assertIn(r"ESCAPED=\\u0041\n", props_txt)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            secrets_dir = tmp / ".chaosterm-secrets"
            pal.ensure_private_dir(secrets_dir)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(secrets_dir.stat().st_mode), 0o700)

            orphan_p12 = secrets_dir / "android-release-signing.p12"
            pal.write_private_bytes(orphan_p12, b"PRECIOUS_25_YEAR_SIGNING_KEY")
            with self.assertRaisesRegex(RuntimeError, "Refusing to overwrite"):
                pal.ensure_apk_release_keystore(secrets_dir=secrets_dir, rotate=False)
            self.assertEqual(orphan_p12.read_bytes(), b"PRECIOUS_25_YEAR_SIGNING_KEY")

            bundle_600k = rpf.build_lock_bundle(
                host_mac="a8:5e:45:11:22:33",
                machine_id="0123456789abcdef0123456789abcdef",
                product_name="Workstation 14",
                board_name="WS14",
                host_lan_ip="192.168.1.20",
                host_iface="eth0",
                host_medium="ethernet",
                phone_mac="24:fc:e5:44:55:66",
                phone_device_payload="strongbox-token-1234",
                phone_binding_mode="phone_seal",
                oidc_sub="100000000000000000000",
                oidc_email="owner@example.com",
                iterations=600_000,
            )
            self.assertEqual(bundle_600k["PBKDF2_ITERATIONS"], 600_000)
            bundle_path = tmp / "bundle-600k.json"
            rpf.write_private_file(bundle_path, json.dumps(bundle_600k))
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(bundle_path.stat().st_mode), 0o600)

            reused = rpf.load_reused_identity_seed(bundle_path)
            self.assertEqual(reused.pbkdf2_iterations, 600_000)
            self.assertEqual(reused.oidc_identity_hash_hex, bundle_600k["ALLOWED_OIDC_IDENTITY_HASH"])

    def test_cross_os_autostart_rendering_and_0600_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_jar = tmp / "chaos-terminal-daemon.jar"
            fake_cfg = tmp / "chaosterm-lock.properties"
            fake_tok = tmp / "cf.token"
            ia.atomic_write_private_bytes(fake_jar, b"PK\x03\x04")
            ia.atomic_write_private_bytes(fake_cfg, b"LOCKED_PRODUCTION_BUILD=true\n")
            ia.atomic_write_private_bytes(fake_tok, b"token-via-file-only\n")

            rc_linux = ia.main(
                [
                    "install",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(tmp),
                    "--daemon-jar",
                    str(fake_jar),
                    "--config",
                    str(fake_cfg),
                    "--cloudflared-token-file",
                    str(fake_tok),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc_linux, 0)
            unit_file = tmp / ".config" / "systemd" / "user" / ia.SYSTEMD_SERVICE_NAME
            self.assertTrue(unit_file.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(unit_file.stat().st_mode), 0o600)
            unit_txt = unit_file.read_text(encoding="utf-8")
            self.assertIn("UMask=0077", unit_txt)
            self.assertIn("--doctor --quiet --offline", unit_txt)
            self.assertIn("--cloudflared-token-file", unit_txt)
            self.assertNotIn("token-via-file-only", unit_txt)

            rc_mac = ia.main(
                [
                    "install",
                    "--os",
                    "darwin",
                    "--home-dir",
                    str(tmp),
                    "--daemon-jar",
                    str(fake_jar),
                    "--config",
                    str(fake_cfg),
                    "--no-activate",
                    "--skip-doctor-preflight",
                ]
            )
            self.assertEqual(rc_mac, 0)
            plist_file = tmp / "Library" / "LaunchAgents" / f"{ia.LAUNCHD_LABEL}.plist"
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(plist_file.stat().st_mode), 0o600)
            plist_data = plistlib.loads(plist_file.read_bytes())
            self.assertEqual(plist_data["Umask"], 0o077)

            _, exec_argv = ia.build_daemon_command_lists(
                java_bin=Path("C:/Java/bin/java.exe"),
                daemon_jar=Path("C:/ChaosTerminal/chaos-terminal-daemon.jar"),
                mode="lan-only",
            )
            win_cmd = ia.build_windows_schtasks_create_argv(exec_argv=exec_argv)
            self.assertEqual(win_cmd[:7], ["schtasks", "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED"])

    def test_wave7_security_tests_llms_routes_zero_inline_js_csp_and_sarif_output(self) -> None:
        # 1. Live repository passes Wave-7 governance checks with 0 findings and retains DesktopConsoleMirrorServer.
        self.assertTrue(
            (REPO_ROOT / "chaos-server/src/main/java/io/shafthq/chaosterm/server/DesktopConsoleMirrorServer.java").is_file()
        )
        self.assertEqual(cgg.check_wave7_governance(REPO_ROOT), [])

        # 2. Inline JS, on* handlers, tab/entity obfuscated javascript: URIs, and srcdoc fail closed in mirror HTML.
        clean_html = '<!doctype html><html><head><script src="/mirror.js"></script></head><body>ok</body></html>'
        self.assertEqual(cgg.verify_mirror_html_zero_inline_js(clean_html, "mirror.html"), [])
        bad_html = (
            '<html><head><script>alert(1)</script></head>'
            '<body><button onclick="x()">hi</button>'
            '<a href="java&#x09;script:void(0)">bad</a>'
            '<iframe srcdoc="&lt;script&gt;1&lt;/script&gt;"></iframe>'
            '<a href="javascript:alert(1)" href="/safe">dup</a>'
            '<script src="" src="/safe.js">alert(1)</script>'
            '<script src="/a.js"/>alert(1)</script></body></html>'
        )
        csp_findings = cgg.verify_mirror_html_zero_inline_js(bad_html, "mirror.html")
        self.assertEqual(len(csp_findings), 7)
        self.assertTrue(all(f.rule_id == "CT-CSP-001" for f in csp_findings))

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_valid_synthetic_repo(root)

            # 3. Missing cited Java/Python test in SECURITY.md fails closed.
            sec_md = root / "SECURITY.md"
            sec_md.write_text(
                sec_md.read_text(encoding="utf-8")
                + "\nVerified by GhostMissingSecurityTest and test_nonexistent_gate.\n",
                encoding="utf-8",
            )
            sec_findings = cgg.verify_security_doc_tests(sec_md, root)
            self.assertEqual(len(sec_findings), 2)
            self.assertTrue(all(f.rule_id == "CT-SEC-001" for f in sec_findings))

            # 4. Broken relative route and path traversal in llms.txt fail closed.
            llms = root / "llms.txt"
            llms.write_text(
                llms.read_text(encoding="utf-8")
                + "\n- [Missing](docs/DOES_NOT_EXIST.md)\n- [Escape](../outside.md)\n",
                encoding="utf-8",
            )
            llms_findings = cgg.verify_llms_txt_repo_routes(llms, root)
            self.assertEqual(len(llms_findings), 2)
            self.assertTrue(all(f.rule_id == "CT-LLMS-002" for f in llms_findings))

            # 5. SARIF 2.1.0 schema emission via to_sarif() and CLI --sarif-out.
            sarif_path = root / "out" / "governance.sarif"
            rc = cgg.main(["--repo-root", str(root), "--check-wave7", "--sarif-out", str(sarif_path)])
            self.assertEqual(rc, 1)
            self.assertTrue(sarif_path.is_file())
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
            self.assertEqual(len(sarif["runs"]), 1)
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "chaos-terminal-governance-gate")
            rule_ids = {r["ruleId"] for r in run["results"]}
            self.assertIn("CT-SEC-001", rule_ids)
            self.assertIn("CT-LLMS-002", rule_ids)
            for res in run["results"]:
                loc = res["locations"][0]["physicalLocation"]
                self.assertTrue(loc["artifactLocation"]["uri"])
                self.assertGreaterEqual(loc["region"]["startLine"], 1)

    def test_supervised_upgrade_verifies_sha256_rolls_back_corrupt_jar_and_preserves_0600_lock(self) -> None:
        import install_autostart as ia
        import stat
        import subprocess

        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            cfg_dir = home / ".config" / "chaos-terminal"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            lock_file = cfg_dir / "chaosterm-lock.properties"
            lock_bytes = b"LOCK_MARKER=preserved\n"
            lock_file.write_bytes(lock_bytes)
            if os.name != "nt":
                os.chmod(lock_file, 0o600)
            lock_mtime_before = lock_file.stat().st_mtime_ns

            def _make_jar(path: Path, marker: bytes) -> Path:
                with zipfile.ZipFile(path, "w") as zf:
                    zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
                    zf.writestr("marker.txt", marker)
                return path

            good_v1 = _make_jar(home / "daemon-v1.jar", b"GOOD_V1")
            bad_v2 = _make_jar(home / "daemon-v2-broken.jar", b"BAD_V2")
            not_a_jar = home / "corrupt-bytes.jar"
            not_a_jar.write_bytes(b"not-a-zip-archive")

            active_jar = ia.stage_persistent_daemon_jar(good_v1, "linux", home_dir=home)
            good_v1_sha = ia.compute_file_sha256(good_v1)
            self.assertEqual(ia.compute_file_sha256(active_jar), good_v1_sha)

            with self.assertRaises(RuntimeError):
                ia.supervised_upgrade_daemon_jar(
                    source_jar=not_a_jar,
                    target_os="linux",
                    java_bin=Path("/usr/bin/java"),
                    home_dir=home,
                )
            self.assertEqual(ia.compute_file_sha256(active_jar), good_v1_sha)

            with self.assertRaises(RuntimeError):
                ia.supervised_upgrade_daemon_jar(
                    source_jar=bad_v2,
                    target_os="linux",
                    java_bin=Path("/usr/bin/java"),
                    home_dir=home,
                    expected_sha256="0" * 64,
                )
            self.assertEqual(ia.compute_file_sha256(active_jar), good_v1_sha)

            bad_v2_sha = ia.compute_file_sha256(bad_v2)
            restarts: list[str] = []

            def _fake_probe(jar_path: Path) -> tuple[bool, str]:
                with zipfile.ZipFile(jar_path, "r") as zf:
                    marker = zf.read("marker.txt")
                if marker == b"BAD_V2":
                    return False, "--status-json exited 1: simulated crash"
                return True, "ok"

            outcome = ia.supervised_upgrade_daemon_jar(
                source_jar=bad_v2,
                target_os="linux",
                java_bin=Path("/usr/bin/java"),
                home_dir=home,
                config_file=lock_file,
                expected_sha256=bad_v2_sha,
                restart_callback=lambda p: restarts.append(ia.compute_file_sha256(p)),
                health_probe=_fake_probe,
            )
            self.assertFalse(outcome["upgraded"])
            self.assertTrue(outcome["rolled_back"])
            self.assertTrue(outcome["restored_healthy"])
            self.assertEqual(outcome["active_sha256"], good_v1_sha)
            self.assertEqual(ia.compute_file_sha256(active_jar), good_v1_sha)
            self.assertEqual(restarts, [bad_v2_sha, good_v1_sha])

            self.assertEqual(lock_file.read_bytes(), lock_bytes)
            self.assertEqual(lock_file.stat().st_mtime_ns, lock_mtime_before)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(lock_file.stat().st_mode), 0o600)

            good_v3 = _make_jar(home / "daemon-v3-good.jar", b"GOOD_V3")
            good_v3_sha = ia.compute_file_sha256(good_v3)
            ok_outcome = ia.supervised_upgrade_daemon_jar(
                source_jar=good_v3,
                target_os="linux",
                java_bin=Path("/usr/bin/java"),
                home_dir=home,
                config_file=lock_file,
                expected_sha256=good_v3_sha,
                health_probe=_fake_probe,
            )
            self.assertTrue(ok_outcome["upgraded"])
            self.assertFalse(ok_outcome["rolled_back"])
            self.assertEqual(ia.compute_file_sha256(active_jar), good_v3_sha)

            def _ok_runner(*_a, **_kw):
                return subprocess.CompletedProcess([], 0, stdout='{"healthy": true, "status": "ok"}', stderr="")

            def _unhealthy_runner(*_a, **_kw):
                return subprocess.CompletedProcess([], 0, stdout='{"healthy": false, "status": "error"}', stderr="")

            class _FakeSock:
                def __init__(self) -> None:
                    self.closed = False

                def close(self) -> None:
                    self.closed = True

            fake_sock = _FakeSock()
            ok_probe, _ = ia.probe_daemon_readiness(
                java_bin=Path("/usr/bin/java"),
                daemon_jar=active_jar,
                port=9443,
                probe_port=True,
                runner=_ok_runner,
                socket_connector=lambda _addr, timeout=5.0: fake_sock,
            )
            self.assertTrue(ok_probe)
            self.assertTrue(fake_sock.closed)

            bad_probe, _ = ia.probe_daemon_readiness(
                java_bin=Path("/usr/bin/java"),
                daemon_jar=active_jar,
                runner=_unhealthy_runner,
            )
            self.assertFalse(bad_probe)

            empty_probe, _ = ia.probe_daemon_readiness(
                java_bin=Path("/usr/bin/java"),
                daemon_jar=active_jar,
                runner=lambda *_a, **_kw: subprocess.CompletedProcess([], 0, stdout="", stderr=""),
            )
            self.assertFalse(empty_probe)

            # 7. CLI upgrade --dry-run verifies digest without mutating active_jar
            before_sha = ia.compute_file_sha256(active_jar)
            rc_dry = ia.main(
                [
                    "upgrade",
                    "--os",
                    "linux",
                    "--home-dir",
                    str(home),
                    "--daemon-jar",
                    str(good_v1),
                    "--expected-sha256",
                    good_v1_sha,
                    "--dry-run",
                    "--json",
                ]
            )
            self.assertEqual(rc_dry, 0)
            self.assertEqual(ia.compute_file_sha256(active_jar), before_sha)

    def test_caliber_brand_gate_passes_live_and_rejects_regressions(self) -> None:
        # 1. Live repository passes fail-closed Caliber v2.0 brand check
        self.assertEqual(cgg.check_brand(REPO_ROOT, require_present=True), [])

        # 2. Mutated copy catches #06080D background, missing <monochrome>, #005596 Sapphire,
        #    wrong applicationId, and safe-zone overflow r_max >= 33dp
        import shutil

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shutil.copytree(REPO_ROOT / "docs" / "brand", root / "docs" / "brand")
            shutil.copytree(REPO_ROOT / "docs" / "assets", root / "docs" / "assets")
            shutil.copytree(REPO_ROOT / "android-app" / "src" / "main" / "res", root / "android-app" / "src" / "main" / "res")
            shutil.copytree(REPO_ROOT / "android-app" / "src" / "main" / "java", root / "android-app" / "src" / "main" / "java")
            shutil.copy2(
                REPO_ROOT / "android-app" / "src" / "main" / "AndroidManifest.xml",
                root / "android-app" / "src" / "main" / "AndroidManifest.xml",
            )
            self.assertEqual(cgg.check_brand(root, require_present=True), [])

            # Mutate background to legacy #06080D
            bg = root / "android-app/src/main/res/drawable/ic_launcher_background.xml"
            bg.write_text(bg.read_text(encoding="utf-8").replace("#FFFFFF", "#06080D"), encoding="utf-8")
            # Remove <monochrome> from ic_launcher.xml
            mip = root / "android-app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml"
            mip.write_text(
                '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">'
                '<background android:drawable="@drawable/ic_launcher_background" />'
                '<foreground android:drawable="@drawable/ic_launcher_foreground" />'
                "</adaptive-icon>\n",
                encoding="utf-8",
            )
            # Inject forbidden Krypton Sapphire #005596 into symbol-primary.svg
            sym = root / "docs/brand/symbol-primary.svg"
            sym.write_text(sym.read_text(encoding="utf-8").replace("#00335C", "#005596"), encoding="utf-8")
            # Mutate applicationId
            am = root / "android-app/src/main/AndroidManifest.xml"
            am.write_text(am.read_text(encoding="utf-8").replace("io.shafthq.chaosterm.android", "com.example.wrong"), encoding="utf-8")
            # Blow safe zone (> 33dp) by doubling foreground scale
            fg = root / "android-app/src/main/res/drawable/ic_launcher_foreground.xml"
            fg.write_text(fg.read_text(encoding="utf-8").replace("0.0703125", "0.14"), encoding="utf-8")

            errs = cgg.check_brand(root, require_present=True)
            self.assertTrue(any("#06080D" in e for e in errs), errs)
            self.assertTrue(any("monochrome" in e for e in errs), errs)
            self.assertTrue(any("#005596" in e for e in errs), errs)
            self.assertTrue(any("io.shafthq.chaosterm.android" in e for e in errs), errs)
            self.assertTrue(any("safe-zone overflow" in e for e in errs), errs)

    def test_caliber_brand_gate_blocks_adversarial_bypasses(self) -> None:
        import shutil
        import struct
        import zlib

        def _make_clean_copy(root: Path) -> None:
            shutil.copytree(REPO_ROOT / "docs" / "brand", root / "docs" / "brand")
            shutil.copytree(REPO_ROOT / "docs" / "assets", root / "docs" / "assets")
            shutil.copytree(REPO_ROOT / "android-app" / "src" / "main" / "res", root / "android-app" / "src" / "main" / "res")
            shutil.copytree(REPO_ROOT / "android-app" / "src" / "main" / "java", root / "android-app" / "src" / "main" / "java")
            shutil.copy2(
                REPO_ROOT / "android-app" / "src" / "main" / "AndroidManifest.xml",
                root / "android-app" / "src" / "main" / "AndroidManifest.xml",
            )

        # 1. P1-1: Manifest path traversal (../outside.xml), absolute path, and symlink confinement
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "repo"
            _make_clean_copy(root)
            outside = Path(tmpdir) / "outside.xml"
            outside.write_text("<vector/>", encoding="utf-8")
            bm_path = root / "docs/brand/brand-manifest.json"
            bm = json.loads(bm_path.read_text(encoding="utf-8"))
            bm["first_party"]["chaosterminal"]["android_icons"]["ic_launcher_background.xml"]["path"] = "../outside.xml"
            bm["first_party"]["chaosterminal"]["assets"]["symbol_primary"]["path"] = "/etc/hosts"
            bm["first_party"]["chaosterminal"]["raster_assets"]["play_store_512"]["path"] = "../outside.xml"
            bm_path.write_text(json.dumps(bm), encoding="utf-8")
            errs = cgg.check_brand(root, require_present=True)
            self.assertTrue(any("path traversal" in e and "android_icons" in e for e in errs), errs)
            self.assertTrue(any("absolute" in e and "assets.symbol_primary" in e for e in errs), errs)
            self.assertTrue(any("path traversal" in e and "raster_assets.play_store_512" in e for e in errs), errs)

        if hasattr(os, "symlink"):
            with tempfile.TemporaryDirectory() as tmpdir:
                root = Path(tmpdir) / "repo"
                _make_clean_copy(root)
                outside = Path(tmpdir) / "outside.svg"
                outside.write_text((root / "docs/brand/symbol-primary.svg").read_text(encoding="utf-8"), encoding="utf-8")
                sym = root / "docs/brand/symbol-primary.svg"
                sym.unlink()
                os.symlink(outside, sym)
                errs = cgg.check_brand(root, require_present=True)
                self.assertTrue(any("symlink" in e for e in errs), errs)

        # 2. P1-2: DOCTYPE/ENTITY, data:, vbscript:, //evil, entity-obfuscated java&#x0a;script:, SMIL, CSS tricks
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _make_clean_copy(root)
            hero = root / "docs/assets/chaos-terminal-hero.svg"

            hero.write_text('<!DOCTYPE svg><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"/>', encoding="utf-8")
            errs = cgg.check_brand(root, require_present=True)
            self.assertTrue(any("DOCTYPE" in e for e in errs), errs)

            for payload, needle in (
                ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><a href="data:text/html,hi"/></svg>', "data:"),
                ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><a href="vbscript:msgbox(1)"/></svg>', "vbscript:"),
                ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><a href="//evil.example/x.svg"/></svg>', "'//'"),
                ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><a href="java&#x0a;script:alert(1)"/></svg>', "javascript:"),
                ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><animate attributeName="x" from="0" to="1"/></svg>', "forbidden SVG tag <animate>"),
                ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><style>@media (prefers-reduced-motion: no-preference) { /* } */ .x { opacity: 1; } } .y { animation: spin 1s linear infinite; }</style></svg>', "unguarded CSS animation"),
                ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><style>@keyframes sneak { to { opacity: 0; } }</style></svg>', "unguarded CSS animation"),
                ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><style>/* unclosed comment</style></svg>', "unclosed CSS comment"),
            ):
                hero.write_text(payload, encoding="utf-8")
                errs = cgg.check_brand(root, require_present=True)
                self.assertTrue(any(needle in e for e in errs), (payload, errs))

        # 3. P1-3: 8-digit hexes (#FF3B4DFF, #FE005596), comment-spoofed bg, sibling <path>, rotation, C curve cmd
        self.assertIn("#FF3B4D", cgg._extract_caliber_hexes("#FF3B4DFF"))
        self.assertIn("#005596", cgg._extract_caliber_hexes("#FE005596"))
        self.assertIsNone(cgg._eval_mlhvz_vertices("M 0 0 C 10 10 20 20 30 30 Z"))

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _make_clean_copy(root)
            bg = root / "android-app/src/main/res/drawable/ic_launcher_background.xml"
            bg.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<vector xmlns:android="http://schemas.android.com/apk/res/android" android:width="108dp" android:height="108dp" android:viewportWidth="108" android:viewportHeight="108">\n'
                "<!-- #FFFFFF -->\n"
                '<path android:fillColor="#FE005596" android:pathData="M0,0H108V108H0Z" />\n'
                "</vector>\n",
                encoding="utf-8",
            )
            fg = root / "android-app/src/main/res/drawable/ic_launcher_foreground.xml"
            fg.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<vector xmlns:android="http://schemas.android.com/apk/res/android" android:width="108dp" android:height="108dp" android:viewportWidth="108" android:viewportHeight="108">\n'
                '<path android:fillColor="#FF3B4DFF" android:pathData="M 0 0 L 108 108 Z" />\n'
                '<group android:translateX="18" android:translateY="18" android:scaleX="0.0703125" android:scaleY="0.0703125" android:rotation="45">\n'
                '<path android:fillColor="#526378" android:pathData="M 294 226 C 300 300 400 400 568 500 Z" />\n'
                '<path android:fillColor="#00335C" android:pathData="M 336 524 L 438 626 L 300 764 L 198 662 Z" />\n'
                '<path android:fillColor="#C4162A" android:pathData="M 536 634 H 832 L 856 658 V 748 L 832 772 H 536 Z" />\n'
                "</group></vector>\n",
                encoding="utf-8",
            )
            errs = cgg.check_brand(root, require_present=True)
            self.assertTrue(any("ic_launcher_background.xml: missing #FFFFFF" in e for e in errs), errs)
            self.assertTrue(any("ic_launcher_background.xml: forbidden hex #005596" in e for e in errs), errs)
            self.assertTrue(any("ic_launcher_foreground.xml: forbidden hex #FF3B4D" in e for e in errs), errs)
            self.assertTrue(any("sibling/untransformed <path>" in e for e in errs), errs)
            self.assertTrue(any("forbidden <group> transform attribute rotation" in e for e in errs), errs)
            self.assertTrue(any("non-MLHVZ pathData" in e for e in errs), errs)

        # 4. P2: PNG tRNS chunk, ic_stat_chaosterm out-of-[2,22] bounds, monochrome overflow, mipmap <background>/<foreground>
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _make_clean_copy(root)
            # Inject a tRNS chunk right after IHDR into play-store-512.png
            png_path = root / "docs/brand/play-store-512.png"
            orig_png = png_path.read_bytes()
            ihdr_end = 8 + 12 + 13
            trns_data = b"\x00\x00\x00\x00\x00\x00"
            trns_chunk = struct.pack(">I", len(trns_data)) + b"tRNS" + trns_data + struct.pack(">I", zlib.crc32(b"tRNS" + trns_data) & 0xFFFFFFFF)
            mutated_png = orig_png[:ihdr_end] + trns_chunk + orig_png[ihdr_end:]
            png_path.write_bytes(mutated_png)

            stat_path = root / "android-app/src/main/res/drawable/ic_stat_chaosterm.xml"
            stat_path.write_text(stat_path.read_text(encoding="utf-8").replace('android:translateX="-2"', 'android:translateX="10"'), encoding="utf-8")

            mono_path = root / "android-app/src/main/res/drawable/ic_launcher_monochrome.xml"
            mono_path.write_text(mono_path.read_text(encoding="utf-8").replace("0.0703125", "0.14"), encoding="utf-8")

            mip_round = root / "android-app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml"
            mip_round.write_text(
                '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">'
                '<monochrome android:drawable="@drawable/ic_launcher_monochrome" />'
                "</adaptive-icon>\n",
                encoding="utf-8",
            )
            errs = cgg.check_brand(root, require_present=True)
            self.assertTrue(any("forbidden PNG tRNS" in e for e in errs), errs)
            self.assertTrue(any("ic_stat_chaosterm.xml" in e and "optical box" in e for e in errs), errs)
            self.assertTrue(any("ic_launcher_monochrome.xml: safe-zone overflow" in e for e in errs), errs)
            self.assertTrue(any("ic_launcher_round.xml" in e and "<background" in e for e in errs), errs)
            self.assertTrue(any("ic_launcher_round.xml" in e and "<foreground" in e for e in errs), errs)

        # 5. CT-193-R2 regressions: nested SVG rglob audit + strict MLHVZ decimal/malformed tokenizer
        self.assertIsNone(cgg._eval_mlhvz_vertices("M 0 0 L ..5 --5 Z"))
        self.assertEqual(cgg._eval_mlhvz_vertices("M 54 54 L .5 -.5 Z"), [(54.0, 54.0), (0.5, -0.5)])

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _make_clean_copy(root)
            nested_brand = root / "docs/brand/sub/evil.svg"
            nested_brand.parent.mkdir(parents=True, exist_ok=True)
            nested_brand.write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><script>alert(1)</script></svg>',
                encoding="utf-8",
            )
            nested_asset = root / "docs/assets/sub/evil.svg"
            nested_asset.parent.mkdir(parents=True, exist_ok=True)
            nested_asset.write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><rect fill="#005596" width="10" height="10"/></svg>',
                encoding="utf-8",
            )
            errs = cgg.check_brand(root, require_present=True)
            self.assertTrue(any("docs/brand/sub/evil.svg" in e and "<script>" in e for e in errs), errs)
            self.assertTrue(any("docs/assets/sub/evil.svg" in e and "#005596" in e for e in errs), errs)

        # 6. #206 DayNight XML, #FF005596/#005596FF, 0xFF0F172A PKCE, OAuth recreate()/uiMode, missing java dir
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _make_clean_copy(root)
            java_pkg = root / "android-app/src/main/java/io/shafthq/chaosterm/android"
            (java_pkg / "AuthAndLockScreensController.java").write_text(
                'class AuthAndLockScreensController { int c = ThemePalette.DARK.bgVoid; String s = "#005596FF"; }\n',
                encoding="utf-8",
            )
            (java_pkg / "OidcPkceAuthManager.java").write_text(
                "class OidcPkceAuthManager { int c = 0xFF0F172A; }\n",
                encoding="utf-8",
            )
            (java_pkg / "OAuthRedirectActivity.java").write_text(
                "class OAuthRedirectActivity { void f() { recreate(); } }\n",
                encoding="utf-8",
            )
            colors_p = root / "android-app/src/main/res/values/colors.xml"
            colors_p.write_text(
                colors_p.read_text(encoding="utf-8").replace(
                    "</resources>",
                    '    <color name="bad_sapphire">#FF005596</color>\n</resources>\n',
                ),
                encoding="utf-8",
            )
            styles_p = root / "android-app/src/main/res/values/styles.xml"
            styles_p.write_text(
                styles_p.read_text(encoding="utf-8").replace(
                    'android:windowLightNavigationBar">true',
                    'android:windowLightNavigationBar">false',
                ),
                encoding="utf-8",
            )
            night_p = root / "android-app/src/main/res/values-night/styles.xml"
            night_p.write_text(
                night_p.read_text(encoding="utf-8").replace(
                    'android:textColorSecondary">@color/caliber_muted',
                    'android:textColorSecondary">@color/caliber_white',
                ),
                encoding="utf-8",
            )
            am_p = root / "android-app/src/main/AndroidManifest.xml"
            am_p.write_text(
                am_p.read_text(encoding="utf-8").replace("|uiMode|", "|"),
                encoding="utf-8",
            )
            errs = cgg.check_brand(root, require_present=True)
            self.assertTrue(any("#005596" in e and "bad_sapphire" in e for e in errs), errs)
            self.assertTrue(any("AuthAndLockScreensController.java" in e and "#005596" in e for e in errs), errs)
            self.assertTrue(any("windowLightNavigationBar" in e for e in errs), errs)
            self.assertTrue(any("values-night/styles.xml" in e and "textColorSecondary" in e for e in errs), errs)
            self.assertTrue(any("ThemePalette.DARK" in e for e in errs), errs)
            self.assertTrue(any("0xFF0F172A" in e for e in errs), errs)
            self.assertTrue(any("COLOR_SCHEME" in e for e in errs), errs)
            self.assertTrue(any("onConfigurationChanged" in e for e in errs), errs)
            self.assertTrue(any("applySystemBars(" in e for e in errs), errs)
            self.assertTrue(any("recreate()" in e for e in errs), errs)
            self.assertTrue(any(".OAuthRedirectActivity missing uiMode" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _make_clean_copy(root)
            shutil.rmtree(root / "android-app/src/main/java")
            errs = cgg.check_brand(root, require_present=True)
            self.assertTrue(any("missing or symlinked Java UI directory" in e for e in errs), errs)

    def test_caliber_duo_assets_gate_and_pending_upstream(self) -> None:
        import hashlib
        import json
        import os
        import shutil
        import struct

        # 1. Real repo assets/brand, assets/fonts/caliber-duo & android-app/src/main/res/font pass cleanly
        self.assertEqual(cgg._check_caliber_duo_assets(REPO_ROOT), [])
        mf_real = json.loads((REPO_ROOT / "assets/fonts/caliber-duo/caliber-duo-font-manifest.json").read_text(encoding="utf-8"))
        self.assertNotIn("pendingUpstream", mf_real)
        css_real = (REPO_ROOT / "assets/fonts/caliber-duo/caliber-duo.css").read_text(encoding="utf-8")
        self.assertIn("url('./CaliberDisplay-Bold.woff2')", css_real)
        self.assertIn("'JetBrains Mono'", css_real)

        # 1b. Android TTF tamper/unlisted file, omitted ttf, unknown missingTtfMasters, duplicate ttf, symlink ancestor, comment-only mono
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shutil.copytree(REPO_ROOT / "assets", root / "assets")
            shutil.copytree(REPO_ROOT / "android-app/src/main/res/font", root / "android-app/src/main/res/font")
            (root / "android-app/src/main/res/font/caliber_display_bold.ttf").write_bytes(b"BAD!" * 4)
            (root / "android-app/src/main/res/font/rogue.ttf").write_bytes(b"x")
            errs = cgg._check_caliber_duo_assets(root)
            self.assertTrue(any("caliber_display_bold.ttf: invalid TrueType magic" in e for e in errs), errs)
            self.assertTrue(any("rogue.ttf: unlisted Android font file" in e for e in errs), errs)

            mf_p = root / "assets/fonts/caliber-duo/caliber-duo-font-manifest.json"
            no_ttf = json.loads(json.dumps(mf_real))
            for ent in no_ttf["fonts"]:
                ent.pop("ttf", None)
            mf_p.write_text(json.dumps(no_ttf), encoding="utf-8")
            e_nottf = cgg._check_caliber_duo_assets(root)
            self.assertTrue(any("missing or invalid ttf object" in e for e in e_nottf), e_nottf)
            self.assertTrue(any("Android TTF coverage" in e for e in e_nottf), e_nottf)

            bad_mf = json.loads(json.dumps(mf_real))
            bad_mf["pendingUpstream"] = {"missingTtfMasters": ["Unknown.ttf", 123]}
            bad_mf["fonts"][1]["ttf"]["file"] = bad_mf["fonts"][0]["ttf"]["file"]
            mf_p.write_text(json.dumps(bad_mf), encoding="utf-8")
            e_bad = cgg._check_caliber_duo_assets(root)
            self.assertTrue(any("unsafe or unknown missingTtfMasters entry" in e for e in e_bad), e_bad)
            self.assertTrue(any("duplicate ttf.file" in e for e in e_bad), e_bad)

            css_p = root / "assets/fonts/caliber-duo/caliber-duo.css"
            css_p.write_text("/* 'JetBrains Mono' */\n" + css_real.replace("'JetBrains Mono'", "'IBM Plex Mono'"), encoding="utf-8")
            self.assertTrue(any("--caliber-font-mono must preserve 'JetBrains Mono'" in e for e in cgg._check_caliber_duo_assets(root)))
            # #253: declaration-level CSS mono check rejects string-embedded, non-:root, and overridden declarations.
            css_p.write_text(
                css_real.replace("'JetBrains Mono'", "'IBM Plex Mono'")
                + "\n.decoy { content: \"; --caliber-font-mono: 'JetBrains Mono'\"; }\n",
                encoding="utf-8",
            )
            self.assertTrue(any("--caliber-font-mono must preserve 'JetBrains Mono'" in e for e in cgg._check_caliber_duo_assets(root)))
            css_p.write_text(
                css_real.replace(":root {", ".not-root {"),
                encoding="utf-8",
            )
            self.assertTrue(any("--caliber-font-mono must preserve 'JetBrains Mono'" in e for e in cgg._check_caliber_duo_assets(root)))
            css_p.write_text(
                css_real.replace(
                    "--caliber-font-mono: 'JetBrains Mono'",
                    "--caliber-font-mono: 'JetBrains Mono', monospace;\n  --caliber-font-mono: 'IBM Plex Mono'",
                ),
                encoding="utf-8",
            )
            self.assertTrue(any("--caliber-font-mono must preserve 'JetBrains Mono'" in e for e in cgg._check_caliber_duo_assets(root)))
            # Adv R1 regressions: @media override, nested &, compound html:root, !important override/valid, uppercase :ROOT.
            for bad_css in (
                css_real + "\n@media (prefers-color-scheme: dark) { :root { --caliber-font-mono: 'IBM Plex Mono'; } }\n",
                css_real.replace("--caliber-font-mono: 'JetBrains Mono'", "--caliber-font-mono: 'JetBrains Mono'; & { --caliber-font-mono: 'IBM Plex Mono'; }\n  --x: 'JetBrains Mono'"),
                css_real + "\nhtml:root { --caliber-font-mono: 'IBM Plex Mono'; }\n",
                css_real.replace("--caliber-font-mono: 'JetBrains Mono'", "--caliber-font-mono: 'IBM Plex Mono' !important;\n  --caliber-font-mono: 'JetBrains Mono'"),
                # Adv R2 regressions: grouping at-rules nested inside :root and @scope (:root)
                css_real.replace("Consolas, monospace;", "Consolas, monospace;\n  @media (min-width: 1px) { --caliber-font-mono: 'IBM Plex Mono'; }"),
                css_real.replace("Consolas, monospace;", "Consolas, monospace;\n  @media (min-width: 1px) { & { --caliber-font-mono: 'IBM Plex Mono'; } }"),
                css_real.replace("Consolas, monospace;", "Consolas, monospace;\n  @supports (display: grid) { --caliber-font-mono: 'IBM Plex Mono'; }"),
                css_real.replace("Consolas, monospace;", "Consolas, monospace;\n  @layer x { --caliber-font-mono: 'IBM Plex Mono'; }"),
                css_real.replace("Consolas, monospace;", "Consolas, monospace;\n  @media (min-width: 1px) { @supports (display: grid) { --caliber-font-mono: 'IBM Plex Mono'; } }"),
                css_real + "\n@scope (:root) { :scope { --caliber-font-mono: 'IBM Plex Mono'; } }\n",
            ):
                css_p.write_text(bad_css, encoding="utf-8")
                self.assertTrue(any("--caliber-font-mono must preserve 'JetBrains Mono'" in e for e in cgg._check_caliber_duo_assets(root)), bad_css)
            for good_css in (
                css_real.replace("monospace;", "monospace !important;"),
                css_real.replace(":root {", ":ROOT {"),
                css_real.replace("Consolas, monospace;", "Consolas, monospace;\n  @media (min-width: 1px) { --caliber-font-mono: 'JetBrains Mono', monospace; }"),
                css_real.replace("Consolas, monospace;", "Consolas, monospace;\n  @supports (display: grid) { --caliber-other: 'IBM Plex Mono'; }"),
            ):
                css_p.write_text(good_css, encoding="utf-8")
                self.assertFalse(any("--caliber-font-mono must preserve 'JetBrains Mono'" in e for e in cgg._check_caliber_duo_assets(root)), good_css)
            css_p.write_text(css_real, encoding="utf-8")

            # Adv R2 regressions: unknown corruptWoff2, missing res/font with partial pending TTF, non-dict ttf with pending TTF
            r2_mf = json.loads(json.dumps(mf_real))
            r2_mf["pendingUpstream"] = {"corruptWoff2": [{"file": "NonExistent.woff2"}]}
            mf_p.write_text(json.dumps(r2_mf), encoding="utf-8")
            self.assertTrue(any("unknown pendingUpstream.corruptWoff2" in e for e in cgg._check_caliber_duo_assets(root)))

            r2_mf2 = json.loads(json.dumps(mf_real))
            r2_mf2["pendingUpstream"] = {"missingTtfMasters": ["CaliberDisplay-Bold.ttf"]}
            r2_mf2["fonts"][0]["ttf"] = "garbage"
            mf_p.write_text(json.dumps(r2_mf2), encoding="utf-8")
            shutil.rmtree(root / "android-app/src/main/res/font")
            e_r2 = cgg._check_caliber_duo_assets(root)
            self.assertTrue(any("missing Android Caliber Duo TTF directory" in e for e in e_r2), e_r2)
            (root / "android-app/src/main/res/font").mkdir(parents=True)
            e_r2b = cgg._check_caliber_duo_assets(root)
            self.assertTrue(any("missing or invalid ttf object" in e for e in e_r2b), e_r2b)

        with tempfile.TemporaryDirectory() as tmpdir, tempfile.TemporaryDirectory() as extdir:
            root = Path(tmpdir)
            shutil.copytree(REPO_ROOT / "assets", root / "assets")
            (root / "android-app/src/main/res").mkdir(parents=True)
            os.symlink(extdir, root / "android-app/src/main/res/font")
            errs = cgg._check_caliber_duo_assets(root)
            self.assertTrue(any("android-app/src/main/res/font: symlink ancestor or directory forbidden" in e for e in errs), errs)

        # 2. Mutated copy catches corrupt Bold WOFF2, @font-face leak, remote URL, wrong aria-label,
        #    comment-in-string spoof, @import, backslash escape, subdir/uppercase/ttf, and EVIL.SVG
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shutil.copytree(REPO_ROOT / "assets", root / "assets")
            mf_p = root / "assets/fonts/caliber-duo/caliber-duo-font-manifest.json"
            mf = json.loads(mf_p.read_text(encoding="utf-8"))
            mf["pendingUpstream"] = {"corruptWoff2": [{"file": "CaliberDisplay-Bold.woff2"}]}
            mf_p.write_text(json.dumps(mf), encoding="utf-8")
            (root / "assets/fonts/caliber-duo/CaliberDisplay-Bold.woff2").write_bytes(b"corrupt")
            (root / "assets/fonts/caliber-duo/sub").mkdir()
            (root / "assets/fonts/caliber-duo/sub/CaliberDisplay-Bold.woff2").write_bytes(b"nested")
            (root / "assets/fonts/caliber-duo/ExtraFont.WOFF2").write_bytes(b"upper")
            (root / "assets/fonts/caliber-duo/CaliberDisplay-Bold.ttf").write_bytes(b"ttf")
            (root / "assets/brand/EVIL.SVG").write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" data-geometry="caliber-v1"><script>x</script></svg>',
                encoding="utf-8",
            )
            css_p = root / "assets/fonts/caliber-duo/caliber-duo.css"
            css_p.write_text(
                css_p.read_text(encoding="utf-8").replace("font-weight: 600;", "font-weight: 700;", 1)
                + '\n.a { content: "/*"; }\n'
                + '@import "https://evil.example/remote.css";\n'
                + '@font-face { src: url("./CaliberDisplay-Bold.woff2") format("woff2"); }\n'
                + '@font-face { src: url("https://cdn.example/x.woff2") format("woff2"); }\n'
                + '@font-face { src: \\75 rl("https://evil.example/e.woff2") format("woff2"); }\n'
                + '@font-face { src: url("./CaliberDisplay-SemiBold.woff2 ") format("woff2"); }\n'
                + '.b { content: "*/"; }\n',
                encoding="utf-8",
            )
            lk_p = root / "assets/brand/chaos-terminal-lockup-light.svg"
            lk_p.write_text(
                lk_p.read_text(encoding="utf-8").replace('aria-label="Chaos Terminal"', 'aria-label="ChaosTerminal"'),
                encoding="utf-8",
            )
            errs = cgg._check_caliber_duo_assets(root)
            for needle in (
                "must not be committed",
                "sub/CaliberDisplay-Bold.woff2",
                "ExtraFont.WOFF2",
                "CaliberDisplay-Bold.ttf",
                "EVIL.SVG",
                "forbidden CSS @import",
                "CSS backslash escape forbidden",
                "disallowed/pending font URL './CaliberDisplay-Bold.woff2'",
                "non-local font URL 'https://cdn.example/x.woff2'",
                "non-local font URL './CaliberDisplay-SemiBold.woff2 '",
                "!= manifest (['Caliber Display'], [600])",
                "aria-label='ChaosTerminal'",
            ):
                self.assertTrue(any(needle in e for e in errs), (needle, errs))

        # 2b. P2 bypasses: WOFF2 meta/priv gap/overlap/align/tail, @font-face dup/prefix/brace/local()/multi-url,
        #     CSS image-set(), non-UTF-8 SVG, and unsafe woff2 names / casefold corruptWoff2
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shutil.copytree(REPO_ROOT / "assets", root / "assets")
            (root / "assets/brand/bad-utf8.svg").write_bytes(b"\xff\xfe")
            css_p = root / "assets/fonts/caliber-duo/caliber-duo.css"
            css_p.write_text(
                css_p.read_text(encoding="utf-8")
                + '\n.bg { background-image: image-set("https://evil.example/p.png" 1x); }\n'
                + '@font-face { font-family: "Caliber Display"; font-weight: 600; font-weight: 100; src: url("./CaliberDisplay-SemiBold.woff2"); }\n'
                + '@font-face { x-font-family: "Caliber Display"; font-family: "Evil"; x-font-weight: 600; font-weight: 100; src: url("./CaliberDisplay-SemiBold.woff2"); }\n'
                + '@font-face { font-family: "Caliber Display"; font-weight: 600; --x: "}"; font-weight: 100; src: url("./CaliberDisplay-SemiBold.woff2"); }\n'
                + '@font-face { font-family: "Caliber Display"; font-weight: 600; src: local("Arial"), url("./CaliberDisplay-SemiBold.woff2"); }\n'
                + '@font-face { font-family: "Caliber Display"; font-weight: 600; src: url("./CaliberDisplay-SemiBold.woff2"), url("./CaliberText-Regular.woff2"); }\n',
                encoding="utf-8",
            )
            mf_p = root / "assets/fonts/caliber-duo/caliber-duo-font-manifest.json"
            mf = json.loads(mf_p.read_text(encoding="utf-8"))
            mf["pendingUpstream"] = {"corruptWoff2": [{"file": "CaliberDisplay-Bold.woff2"}]}
            mf["fonts"].append({"family": "Caliber Display", "weight": 700, "woff2": {"file": "caliberdisplay-bold.woff2", "bytes": 48, "sha256": "0" * 64}})
            (root / "assets/fonts/caliber-duo/caliberdisplay-bold.woff2").write_bytes(b"x" * 48)
            mf_p.write_text(json.dumps(mf), encoding="utf-8")
            errs = cgg._check_caliber_duo_assets(root)
            for needle in (
                "bad-utf8.svg: unable to read SVG",
                "forbidden CSS image-set()",
                "forbidden URI scheme 'https://'",
                "local() font fallback forbidden",
                "must declare exactly 1 url()",
                "!= manifest (['Caliber Display'], [600])",
                "has (['Evil'], [100])",
                "caliberdisplay-bold.woff2: corrupt pendingUpstream WOFF2 must not be committed",
            ):
                self.assertTrue(any(needle in e for e in errs), (needle, errs))

        for bad_name in ("C:evil.woff2", "a\nb.woff2", ".woff2", "../x.woff2"):
            self.assertFalse(cgg._is_safe_woff2_name(bad_name), bad_name)

        # Synthetic WOFF2 table dir (1 custom table tag=0x3F, orig_len=1, comp_sz=1 -> off=54, stream_end=55)
        def _mk_woff2(meta_off: int, meta_len: int, meta_orig: int, priv_off: int, priv_len: int, total: int) -> bytes:
            hdr = struct.pack(">4sIIHHIIHHIIIII", b"wOF2", 0x00010000, total, 1, 0, 1, 1, 1, 0, meta_off, meta_len, meta_orig, priv_off, priv_len)
            tdir = b"\x3fTEST\x01"
            return hdr + tdir + b"\x00" * (total - len(hdr) - len(tdir))

        self.assertIsNotNone(cgg._validate_woff2_bytes(_mk_woff2(996, 4, 4, 0, 0, 1000)))
        self.assertIsNotNone(cgg._validate_woff2_bytes(_mk_woff2(56, 8, 8, 56, 8, 64)))
        self.assertIsNotNone(cgg._validate_woff2_bytes(_mk_woff2(57, 3, 3, 0, 0, 60)))
        self.assertIsNotNone(cgg._validate_woff2_bytes(_mk_woff2(56, 4, 4, 0, 0, 1000)))
        self.assertIsNotNone(cgg._validate_woff2_bytes(_mk_woff2(56, 4, 0, 0, 0, 60)))
        self.assertIsNone(cgg._validate_woff2_bytes(_mk_woff2(56, 4, 4, 0, 0, 60)))

        # 3. Literal "/*" inside CSS string is NOT a false-positive unclosed comment
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shutil.copytree(REPO_ROOT / "assets", root / "assets")
            css_p = root / "assets/fonts/caliber-duo/caliber-duo.css"
            css_p.write_text(css_p.read_text(encoding="utf-8") + '\n.ok { content: "/*"; }\n', encoding="utf-8")
            self.assertEqual(cgg._check_caliber_duo_assets(root), [])

        # 4. Missing @font-face rule fails
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shutil.copytree(REPO_ROOT / "assets", root / "assets")
            css_p = root / "assets/fonts/caliber-duo/caliber-duo.css"
            css_p.write_text("", encoding="utf-8")
            errs = cgg._check_caliber_duo_assets(root)
            self.assertTrue(any("missing @font-face rule for CaliberDisplay-SemiBold.woff2" in e for e in errs), errs)

        # 5. Malformed manifest JSON shapes, empty fonts, invalid UTF-8 CSS, and forged 48B WOFF2 stub
        for label, bad_mf, expected_sub in (
            ("list_root", "[]", "root JSON value must be an object"),
            (
                "bad_corrupt_type",
                json.dumps({"schema": "caliber-font-manifest/v1", "geometry": "caliber-v1", "fontSuiteId": "caliber-duo-v1", "pendingUpstream": {"corruptWoff2": 123}, "fonts": []}),
                "corruptWoff2 must be a list",
            ),
            (
                "empty_fonts",
                json.dumps({"schema": "caliber-font-manifest/v1", "geometry": "caliber-v1", "fontSuiteId": "caliber-duo-v1", "fonts": []}),
                "fonts must be a non-empty list",
            ),
        ):
            with tempfile.TemporaryDirectory() as tmpdir:
                root = Path(tmpdir)
                shutil.copytree(REPO_ROOT / "assets", root / "assets")
                (root / "assets/fonts/caliber-duo/caliber-duo-font-manifest.json").write_text(bad_mf, encoding="utf-8")
                errs = cgg._check_caliber_duo_assets(root)
                self.assertTrue(any(expected_sub in e for e in errs), (label, errs))

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shutil.copytree(REPO_ROOT / "assets", root / "assets")
            (root / "assets/fonts/caliber-duo/caliber-duo.css").write_bytes(b"\xff\xfe")
            errs = cgg._check_caliber_duo_assets(root)
            self.assertTrue(any("unreadable UTF-8 CSS" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shutil.copytree(REPO_ROOT / "assets", root / "assets")
            stub = struct.pack(">4sIIHHIIHHIIIII", b"wOF2", 0, 48, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0)
            target = root / "assets/fonts/caliber-duo/CaliberDisplay-SemiBold.woff2"
            target.write_bytes(stub)
            mf_p = root / "assets/fonts/caliber-duo/caliber-duo-font-manifest.json"
            mf = json.loads(mf_p.read_text(encoding="utf-8"))
            for ent in mf["fonts"]:
                if ent["woff2"]["file"] == "CaliberDisplay-SemiBold.woff2":
                    ent["woff2"]["bytes"] = len(stub)
                    ent["woff2"]["sha256"] = hashlib.sha256(stub).hexdigest()
            mf_p.write_text(json.dumps(mf), encoding="utf-8")
            errs = cgg._check_caliber_duo_assets(root)
            self.assertTrue(any("invalid WOFF2 header" in e for e in errs), errs)

        # 6. Symlinked top-level assets/ dir fails closed
        with tempfile.TemporaryDirectory() as tmpdir, tempfile.TemporaryDirectory() as extdir:
            root = Path(tmpdir)
            os.symlink(extdir, root / "assets")
            errs = cgg._check_caliber_duo_assets(root)
            self.assertTrue(any("assets: symlink directory forbidden" in e for e in errs), errs)

    def test_neutrality_gate_blocks_device_model_prefix_and_trailing_import_comment(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "ci_neutrality_gate", REPO_ROOT / "scripts" / "ci_neutrality_gate.py"
        )
        assert spec and spec.loader
        ng = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ng)

        banned_dev = bytes.fromhex("736d2d7339").decode("ascii") + "38b"
        banned_prov = bytes.fromhex("676f6f676c65").decode("ascii")
        # Valid third-party SDK import allowed, trailing comment with banned provider rejected
        self.assertTrue(
            ng._is_allowed_provider_line(
                "android-app/src/main/java/Foo.java",
                f"import com.{banned_prov}.zxing.Result;",
            )
        )
        self.assertFalse(
            ng._is_allowed_provider_line(
                "android-app/src/main/java/Foo.java",
                f"import com.{banned_prov}.zxing.Result; // {banned_prov} branding",
            )
        )
        self.assertIsNotNone(ng._DEVICE_RE.search(f"device={banned_dev}"))
        self.assertTrue(ng._is_in_scope(".github/workflows/ci.yml"))
        self.assertTrue(ng._is_in_scope("CLAUDE.md"))
        self.assertTrue(ng._is_in_scope(".clinerules"))

    def test_caliber_v2_chrome_invariants_gate_and_regressions(self) -> None:
        import shutil

        pkg_rel = "android-app/src/main/java/io/shafthq/chaosterm/android"

        def _make_reader(root: Path):
            def _read(rel_path: str) -> str | None:
                p = root / rel_path
                if not p.is_file():
                    return None
                return cgg._strip_java_comments_preserving_lines(p.read_text(encoding="utf-8"))

            return _read

        self.assertEqual(cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(REPO_ROOT)), [])

        def _copy_pkg(dst: Path) -> Path:
            src_pkg = REPO_ROOT / pkg_rel
            dst_pkg = dst / pkg_rel
            dst_pkg.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(src_pkg, dst_pkg)
            return dst_pkg

        # Negative 1: VerticalTabDrawerView duplicate Local Shell, legacy header/legend, non-neutral strokes.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkg = _copy_pkg(root)
            drawer = pkg / "VerticalTabDrawerView.java"
            txt = drawer.read_text(encoding="utf-8")
            txt = txt.replace(
                "callback.onNewLocalTerminal();",
                "callback.onNewLocalTerminal(); callback.onNewLocalTerminal();",
                1,
            )
            txt = txt.replace(
                "needsInputJumpBg.setStroke(dp(1), theme.border);",
                "needsInputJumpBg.setStroke(dp(1), theme.amber);",
                1,
            )
            txt = txt.replace(
                "newLocalBtnBg.setStroke(dp(1), theme.border);",
                "newLocalBtnBg.setStroke(dp(1), theme.accentBlue);",
                1,
            )
            txt += '\nString _dup = "LOCAL DEVICE";\nObject statusLegendRow = null;\n'
            drawer.write_text(txt, encoding="utf-8")
            errs = cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(root))
            for needle in (
                "LOCAL DEVICE",
                "statusLegendRow",
                "callback.onNewLocalTerminal()",
                "needsInputJumpBg",
                "newLocalBtnBg",
            ):
                self.assertTrue(any(needle in e for e in errs), (needle, errs))

        # Positive lambda single-expression setStroke(dp(1), theme.border) must not false-positive.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkg = _copy_pkg(root)
            drawer = pkg / "VerticalTabDrawerView.java"
            drawer.write_text(
                drawer.read_text(encoding="utf-8")
                + "\nRunnable _r = () -> needsInputJumpBg.setStroke(dp(1), theme.border);\n"
                + "Consumer<View> _c = v -> apply(v, () -> newLocalBtnBg.setStroke(dp(1), next.border));\n",
                encoding="utf-8",
            )
            self.assertEqual(cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(root)), [])

        # Negative 2: ThemePalette.DARK jumpPillFill (#C4162A fails SC 1.4.11 < 3.0:1), low-contrast text, border vs rawCyanTint/bgCarbon, unparseable rawCyanTint still checks other pairs.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkg = _copy_pkg(root)
            tp = pkg / "ThemePalette.java"
            txt = tp.read_text(encoding="utf-8")
            txt = txt.replace("0xFF0F172A, // bgCarbon", "0xFF1E293B, // bgCarbon", 1)
            txt = txt.replace("0xFFE11D48, // jumpPillFill", "0xFFC4162A, // jumpPillFill", 1)
            txt = txt.replace("0xFFFFFFFF, // jumpPillText", "0xFF64748B, // jumpPillText", 1)
            txt = txt.replace("0xFF64748B, // border", "0xFF627287, // border", 1)
            txt = txt.replace("0xFF64748B, // modOffBorder", "0xFF627287, // modOffBorder", 1)
            tp.write_text(txt, encoding="utf-8")
            errs = cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(root))
            self.assertTrue(any("DARK.jumpPillFill contrast vs bgVoid" in e for e in errs), errs)
            self.assertTrue(any("DARK.jumpPillFill contrast vs bgCarbon" in e for e in errs), errs)
            self.assertTrue(any("DARK.jumpPillFill contrast vs bgElevated" in e for e in errs), errs)
            self.assertTrue(any("DARK.jumpPillText" in e for e in errs), errs)
            self.assertTrue(any("DARK.border contrast vs rawCyanTint" in e for e in errs), errs)
            self.assertTrue(any("DARK.border contrast vs bgCarbon" in e for e in errs), errs)
            self.assertTrue(any("DARK.modOffBorder contrast vs rawCyanTint" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkg = _copy_pkg(root)
            tp = pkg / "ThemePalette.java"
            txt = tp.read_text(encoding="utf-8")
            txt = txt.replace("0xFF1E293B, // rawCyanTint", "BAD_TINT, // rawCyanTint", 1)
            txt = txt.replace("0xFFE11D48, // jumpPillFill", "0xFFC4162A, // jumpPillFill", 1)
            tp.write_text(txt, encoding="utf-8")
            errs = cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(root))
            self.assertTrue(any("DARK.rawCyanTint" in e for e in errs), errs)
            self.assertTrue(any("DARK.jumpPillFill contrast vs bgVoid" in e for e in errs), errs)

        # Negative 3: ThemePalette.DARK missing initializer fails closed; comments do not spoof.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkg = _copy_pkg(root)
            tp = pkg / "ThemePalette.java"
            tp.write_text(
                "// public static final ThemePalette DARK = new ThemePalette("
                + ", ".join(["0xFF0F172A"] * 28)
                + ");\npublic final class ThemePalette {}\n",
                encoding="utf-8",
            )
            errs = cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(root))
            self.assertTrue(any("missing ThemePalette.DARK initializer" in e for e in errs), errs)

        # Negative 4: TerminalKeyDockController off-scale typography, this.<icon>, cast/bare receiver, missing SP unit.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkg = _copy_pkg(root)
            dock = pkg / "TerminalKeyDockController.java"
            txt = dock.read_text(encoding="utf-8")
            txt = txt.replace(
                "armedChordHudLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);",
                "armedChordHudLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);",
                1,
            )
            txt = txt.replace(
                "removeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);",
                "this.removeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);",
                1,
            )
            txt = txt.replace(
                "rawLiveStatusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);",
                "rawLiveStatusView.setTextSize(11f);",
                1,
            )
            txt += '\n((TextView) v).setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f);\n// bad.setTextSize(99f);\nString _s = "other.setTextSize(99f)";\n'
            dock.write_text(txt, encoding="utf-8")
            errs = cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(root))
            self.assertTrue(any("off-scale chrome size 13f" in e for e in errs), errs)
            self.assertTrue(any("icon glyph this.removeBtn.setTextSize=15f" in e for e in errs), errs)
            self.assertTrue(any("rawLiveStatusView.setTextSize(11f)" in e for e in errs), errs)
            self.assertTrue(any("off-scale chrome size 18f" in e for e in errs), errs)
            self.assertFalse(any("99f" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkg = _copy_pkg(root)
            (pkg / "TerminalKeyDockController.java").write_text("final class TerminalKeyDockController {}\n", encoding="utf-8")
            errs = cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(root))
            self.assertTrue(any("expected at least one setTextSize call" in e for e in errs), errs)

        # Negative 5: C3 sheet 48dp X dismiss buttons, ';' boundary, var binding & MIN_TOUCH_TARGET_DP.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkg = _copy_pkg(root)
            uikit = pkg / "TerminalUiKit.java"
            uikit.write_text(
                uikit.read_text(encoding="utf-8").replace("MIN_TOUCH_TARGET_DP = 48;", "MIN_TOUCH_TARGET_DP = 40;", 1),
                encoding="utf-8",
            )
            approval = pkg / "AguiInterruptApprovalSheet.java"
            approval.write_text(
                approval.read_text(encoding="utf-8").replace('"Close approval sheet"', '"Dismiss"'),
                encoding="utf-8",
            )
            copy_ctrl = pkg / "TerminalCopySheetController.java"
            copy_txt = copy_ctrl.read_text(encoding="utf-8")
            copy_txt = copy_txt.replace(
                "headerRow.addView(closeBtn, new LinearLayout.LayoutParams(dp(48), dp(48)));",
                "headerRow.addView(closeBtn, new LinearLayout.LayoutParams(dp(40), dp(40)));",
                1,
            )
            copy_txt = copy_txt.replace(
                '"Close rename session dialog"',
                '"Dismiss"; String _decoy = "Close rename session dialog"',
                1,
            )
            copy_txt = copy_txt.replace(
                "TextView closeXBtn =",
                "TextView wrongBtn =",
                1,
            )
            copy_ctrl.write_text(copy_txt, encoding="utf-8")
            errs = cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(root))
            self.assertTrue(any("MIN_TOUCH_TARGET_DP must be >= 48" in e for e in errs), errs)
            self.assertTrue(any("Close approval sheet" in e for e in errs), errs)
            self.assertTrue(any("Close paste preview" in e for e in errs), errs)
            self.assertTrue(any("Close rename session dialog" in e for e in errs), errs)
            self.assertTrue(any("Close agent question" in e for e in errs), errs)

        # Negative 6: Missing files are read at most once (check_brand emits 1 error per missing file).
        seen_reads: list[str] = []

        def _counting_missing_reader(rel_path: str) -> str | None:
            seen_reads.append(rel_path)
            return None

        self.assertEqual(cgg._check_caliber_v2_chrome_invariants(pkg_rel, _counting_missing_reader), [])
        self.assertEqual(len(seen_reads), len(set(seen_reads)), seen_reads)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shutil.copytree(REPO_ROOT / "docs" / "brand", root / "docs" / "brand")
            shutil.copytree(REPO_ROOT / "docs" / "assets", root / "docs" / "assets")
            shutil.copytree(REPO_ROOT / "android-app" / "src" / "main" / "res", root / "android-app" / "src" / "main" / "res")
            shutil.copytree(REPO_ROOT / "android-app" / "src" / "main" / "java", root / "android-app" / "src" / "main" / "java")
            shutil.copy2(
                REPO_ROOT / "android-app" / "src" / "main" / "AndroidManifest.xml",
                root / "android-app" / "src" / "main" / "AndroidManifest.xml",
            )
            (root / pkg_rel / "VerticalTabDrawerView.java").unlink()
            brand_errs = cgg.check_brand(root, require_present=True)
            drawer_errs = [e for e in brand_errs if "VerticalTabDrawerView.java" in e]
            self.assertEqual(len(drawer_errs), 1, drawer_errs)

        # Positive 7: Harmless local var rename & color helper call still pass inline 48dp X gate.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkg = _copy_pkg(root)
            copy_ctrl = pkg / "TerminalCopySheetController.java"
            copy_txt = copy_ctrl.read_text(encoding="utf-8")
            copy_txt = copy_txt.replace("closeXBtn", "dismissBtn").replace(
                'activity, "✕", pal.textMuted, "Close agent question"',
                'activity, "✕", resolveMuted(pal), "Close agent question"',
            )
            copy_ctrl.write_text(copy_txt, encoding="utf-8")
            self.assertEqual(cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(root)), [])

        # Positive 7: Valid WCAG contrast math sanity check against known Cycle 2 values.
        self.assertGreaterEqual(cgg._wcag_contrast_ratio(0xFFE11D48, 0xFF0F172A), 3.79)
        self.assertGreaterEqual(cgg._wcag_contrast_ratio(0xFFFFFFFF, 0xFFE11D48), 4.69)
        self.assertLess(cgg._wcag_contrast_ratio(0xFFC4162A, 0xFF0F172A), 3.0)

        # Negative 8: Unified single-sheet session actions (#325) and Caliber v2.1 0ms/400ms (#314) regressions caught.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkg = _copy_pkg(root)
            drawer = pkg / "VerticalTabDrawerView.java"
            drawer.write_text(
                drawer.read_text(encoding="utf-8")
                + '\nclass _Reg { int t = android.R.style.Theme_Material_Dialog_Alert; String s = "Close Session"; }\n',
                encoding="utf-8",
            )
            copy_ctrl = pkg / "TerminalCopySheetController.java"
            copy_ctrl.write_text(
                copy_ctrl.read_text(encoding="utf-8")
                .replace("dismissSoftKeyboardBeforeModal();", "")
                .replace("SOFT_INPUT_STATE_ALWAYS_HIDDEN", "SOFT_INPUT_STATE_UNCHANGED"),
                encoding="utf-8",
            )
            motion = pkg / "caliber" / "CaliberTerminalMotion.java"
            motion.write_text(
                motion.read_text(encoding="utf-8").replace("HIGH_FREQ_DURATION_MS = 0L", "HIGH_FREQ_DURATION_MS = 16L"),
                encoding="utf-8",
            )
            comp = pkg / "caliber" / "CaliberTerminalComponents.java"
            comp.write_text(
                comp.read_text(encoding="utf-8").replace("LAUNCH_FANOUT_MAX_MS = 400L", "LAUNCH_FANOUT_MAX_MS = 650L"),
                encoding="utf-8",
            )
            errs = cgg._check_caliber_v2_chrome_invariants(pkg_rel, _make_reader(root))
            self.assertTrue(any("Theme_Material_Dialog_Alert" in e for e in errs), errs)
            self.assertTrue(any("auto-dismiss IME" in e for e in errs), errs)
            self.assertTrue(any("SOFT_INPUT_STATE_ALWAYS_HIDDEN" in e for e in errs), errs)
            self.assertTrue(any("HIGH_FREQ_DURATION_MS = 0L" in e for e in errs), errs)
            self.assertTrue(any("LAUNCH_FANOUT_MAX_MS must be <= 400L" in e for e in errs), errs)

    def test_ci_and_security_audit_macos_concurrency_and_swiftpm_hardening(self) -> None:
        ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        ci_apple_yml = (REPO_ROOT / ".github" / "workflows" / "ci-apple.yml").read_text(encoding="utf-8")
        sec_yml = (REPO_ROOT / ".github" / "workflows" / "security-audit.yml").read_text(encoding="utf-8")
        readme_md = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        expected_cancel = "cancel-in-progress: ${{ github.event_name == 'pull_request' }}"
        self.assertIn(expected_cancel, ci_yml)
        self.assertIn(expected_cancel, ci_apple_yml)
        self.assertIn(expected_cancel, sec_yml)
        self.assertNotIn("cancel-in-progress: true", ci_yml)
        self.assertNotIn("cancel-in-progress: true", ci_apple_yml)
        self.assertNotIn("cancel-in-progress: true", sec_yml)
        # D3-B: README-badged ci.yml must contain zero starved macos-* runner dependencies.
        self.assertNotIn("macos-", ci_yml)
        self.assertIn("macos-latest", ci_apple_yml)
        self.assertIn("swift test --package-path apple-client/CaliberTerminalKit", ci_apple_yml)
        self.assertIn("xtool.app.zip", ci_apple_yml)
        self.assertIn(
            "https://img.shields.io/github/actions/workflow/status/AutomatestHQ/chaos-terminal/ci.yml?branch=main&style=flat-square&labelColor=0F172A&label=ci",
            readme_md,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
