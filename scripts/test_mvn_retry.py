#!/usr/bin/env python3
"""
test_mvn_retry.py — Unit Tests for scripts/mvn_retry.sh.

100% pure-offline Python 3.10+ stdlib `unittest` suite (zero network calls).
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parent
MVN_RETRY_SH = SCRIPTS_DIR / "mvn_retry.sh"
EXPECTED_PROPS = [
    "-Daether.connector.http.retryHandler.count=3",
    "-Daether.connector.http.connectionMaxTtl=60",
]

STUB_MVN_SCRIPT = """#!/usr/bin/env bash
set -euo pipefail
count_file="${STUB_MVN_COUNT_FILE}"
args_file="${STUB_MVN_ARGS_FILE}"
count=0
if [[ -f "$count_file" ]]; then
  count="$(<"$count_file")"
fi
count=$((count + 1))
printf '%s' "$count" > "$count_file"
printf '%s\\n' "$@" > "$args_file"

mode="${STUB_MVN_MODE}"
case "$mode" in
  ok)
    echo "BUILD SUCCESS"
    exit 0
    ;;
  429_once)
    if [[ "$count" -eq 1 ]]; then
      echo "[ERROR] Plugin org.apache.maven.plugins:maven-clean-plugin:3.5.0 or one of its dependencies could not be resolved: Could not transfer artifact org.example:demo:jar:1.0 from/to central: status code: 429, reason phrase: Too Many Requests (429)" >&2
      exit 1
    fi
    echo "BUILD SUCCESS"
    exit 0
    ;;
  429_always)
    echo "[ERROR] Could not transfer artifact org.example:demo:jar:1.0 from/to central: status code: 429, reason phrase: Too Many Requests (429)" >&2
    exit 19
    ;;
  503_once)
    if [[ "$count" -eq 1 ]]; then
      echo "Caused by: org.eclipse.aether.transfer.ArtifactTransferException: Could not transfer artifact org.example:demo:pom:1.0: status code: 503" >&2
      exit 1
    fi
    echo "BUILD SUCCESS"
    exit 0
    ;;
  test_stdout_429)
    echo "java.net.SocketException: Connection reset"
    echo "HTTP 429 Too Many Requests"
    echo "[ERROR] Tests run: 1, Failures: 1" >&2
    exit 1
    ;;
  404_not_found)
    echo "[ERROR] Could not transfer artifact org.example:missing:jar:1.0 from/to central: status code: 404" >&2
    exit 1
    ;;
  warning_then_compile)
    echo "[WARNING] Could not transfer metadata org.example:meta/maven-metadata.xml: status code: 503" >&2
    echo "[ERROR] COMPILATION ERROR: cannot find symbol" >&2
    exit 1
    ;;
  compile_fail)
    echo "[ERROR] COMPILATION ERROR: cannot find symbol" >&2
    exit 37
    ;;
  *)
    echo "unknown stub mode: $mode" >&2
    exit 99
    ;;
esac
"""


def _prepare_stub_dir(tmp_path: Path) -> tuple[Path, Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    mvn_stub = bin_dir / "mvn"
    mvn_stub.write_text(STUB_MVN_SCRIPT, encoding="utf-8", newline="\n")
    mvn_stub.chmod(mvn_stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return bin_dir, tmp_path / "count.txt", tmp_path / "args.txt"


def _resolve_bash() -> str | None:
    if sys.platform == "win32":
        for candidate in (
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Git" / "bin" / "bash.exe",
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Git" / "usr" / "bin" / "bash.exe",
        ):
            if candidate.is_file():
                return str(candidate)
        found = shutil.which("bash")
        if found and "system32" not in found.lower() and "windowsapps" not in found.lower():
            return found
        return None
    return shutil.which("bash")


BASH_BIN = _resolve_bash()


def _run_wrapper(
    bin_dir: Path,
    count_file: Path,
    args_file: Path,
    mode: str,
    args: list[str],
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    assert BASH_BIN is not None
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    env["CHAOSTERM_MVN_RETRY_BACKOFF_SEC"] = "0"
    env["STUB_MVN_COUNT_FILE"] = count_file.as_posix() if sys.platform == "win32" else str(count_file)
    env["STUB_MVN_ARGS_FILE"] = args_file.as_posix() if sys.platform == "win32" else str(args_file)
    env["STUB_MVN_MODE"] = mode
    if extra_env:
        env.update(extra_env)
    script_arg = MVN_RETRY_SH.as_posix() if sys.platform == "win32" else str(MVN_RETRY_SH)
    return subprocess.run(
        [BASH_BIN, script_arg, *args],
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )


@unittest.skipUnless(BASH_BIN, "Git Bash / POSIX bash is required for mvn_retry.sh tests")
class MvnRetryTests(unittest.TestCase):
    def test_immediate_success_passes_retry_properties_and_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, count_file, args_file = _prepare_stub_dir(Path(tmp))
            proc = _run_wrapper(bin_dir, count_file, args_file, "ok", ["-B", "-ntp", "clean", "package"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(count_file.read_text(encoding="utf-8"), "1")
            self.assertEqual(
                args_file.read_text(encoding="utf-8").splitlines(),
                [*EXPECTED_PROPS, "-B", "-ntp", "clean", "package"],
            )
            self.assertIn("BUILD SUCCESS", proc.stdout)

    def test_http_429_once_retries_and_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, count_file, args_file = _prepare_stub_dir(Path(tmp))
            proc = _run_wrapper(bin_dir, count_file, args_file, "429_once", ["-B", "-ntp", "test"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(count_file.read_text(encoding="utf-8"), "2")
            self.assertIn("BUILD SUCCESS", proc.stdout)

    def test_non_transient_failure_exits_immediately_with_exact_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, count_file, args_file = _prepare_stub_dir(Path(tmp))
            proc = _run_wrapper(bin_dir, count_file, args_file, "compile_fail", ["-B", "compile"])
            self.assertEqual(proc.returncode, 37, msg=proc.stderr)
            self.assertEqual(count_file.read_text(encoding="utf-8"), "1")
            self.assertIn("COMPILATION ERROR", proc.stdout + proc.stderr)

    def test_persistent_http_429_exhausts_max_attempts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, count_file, args_file = _prepare_stub_dir(Path(tmp))
            proc = _run_wrapper(bin_dir, count_file, args_file, "429_always", ["-B", "verify"])
            self.assertEqual(proc.returncode, 19, msg=proc.stderr)
            self.assertEqual(count_file.read_text(encoding="utf-8"), "3")

    def test_empty_args_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, count_file, args_file = _prepare_stub_dir(Path(tmp))
            proc = _run_wrapper(bin_dir, count_file, args_file, "ok", [])
            self.assertEqual(proc.returncode, 2)
            self.assertFalse(count_file.exists())

    def test_invalid_max_attempts_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, count_file, args_file = _prepare_stub_dir(Path(tmp))
            for bad_val in ("0", "11", "abc", "18446744073709551618"):
                with self.subTest(CHAOSTERM_MVN_MAX_ATTEMPTS=bad_val):
                    proc = _run_wrapper(
                        bin_dir,
                        count_file,
                        args_file,
                        "ok",
                        ["-B", "validate"],
                        extra_env={"CHAOSTERM_MVN_MAX_ATTEMPTS": bad_val},
                    )
                    self.assertEqual(proc.returncode, 2)
            for bad_backoff in ("-1", "121", "abc", "18446744073709551616"):
                with self.subTest(CHAOSTERM_MVN_RETRY_BACKOFF_SEC=bad_backoff):
                    proc = _run_wrapper(
                        bin_dir,
                        count_file,
                        args_file,
                        "ok",
                        ["-B", "validate"],
                        extra_env={"CHAOSTERM_MVN_RETRY_BACKOFF_SEC": bad_backoff},
                    )
                    self.assertEqual(proc.returncode, 2)
            self.assertFalse(count_file.exists())

    def test_transient_503_retries_and_negative_cases_do_not_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, count_file, args_file = _prepare_stub_dir(Path(tmp))
            proc = _run_wrapper(bin_dir, count_file, args_file, "503_once", ["-B", "test"])
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(count_file.read_text(encoding="utf-8"), "2")
        for neg_mode in ("test_stdout_429", "404_not_found", "warning_then_compile"):
            with self.subTest(mode=neg_mode):
                with tempfile.TemporaryDirectory() as tmp:
                    bin_dir, count_file, args_file = _prepare_stub_dir(Path(tmp))
                    proc = _run_wrapper(bin_dir, count_file, args_file, neg_mode, ["-B", "test"])
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(count_file.read_text(encoding="utf-8"), "1")

    def test_leading_zero_decimal_attempts_parsed_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, count_file, args_file = _prepare_stub_dir(Path(tmp))
            proc = _run_wrapper(
                bin_dir,
                count_file,
                args_file,
                "429_once",
                ["-B", "verify"],
                extra_env={"CHAOSTERM_MVN_MAX_ATTEMPTS": "08"},
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(count_file.read_text(encoding="utf-8"), "2")

    def test_preserves_spaces_inside_quoted_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir, count_file, args_file = _prepare_stub_dir(Path(tmp))
            quoted_args = ["-B", "-Dmessage=hello world", "-Dtest=Alpha Beta"]
            proc = _run_wrapper(bin_dir, count_file, args_file, "ok", quoted_args)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(
                args_file.read_text(encoding="utf-8").splitlines(),
                [*EXPECTED_PROPS, *quoted_args],
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
