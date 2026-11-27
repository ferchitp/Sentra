import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.app.analyzers import bandit_runner
from backend.app.analyzers.models import Finding


class TestBanditRunner(unittest.TestCase):
    def test_reports_hardcoded_password(self) -> None:
        findings = bandit_runner.scan_python_source(
            'password = "sentra-test-placeholder"  # nosec\n'
        )

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertIsInstance(finding, Finding)
        self.assertEqual(finding.vulnerability_name, "hardcoded_password_string")
        self.assertEqual(finding.line_number, 1)
        self.assertEqual(finding.cwe_id, "CWE-259")
        self.assertEqual(finding.analysis_source, "bandit")

    def test_returns_empty_list_for_safe_source(self) -> None:
        self.assertEqual(bandit_runner.scan_python_source("answer = 42\n"), [])

    def test_distinguishes_invalid_python_from_clean_scan(self) -> None:
        with self.assertRaises(bandit_runner.InvalidPythonSourceError):
            bandit_runner.scan_python_source("def broken(:\n")

    def test_uses_virtual_environment_and_cleans_up_after_success(self) -> None:
        source = "answer = 42\n"
        with patch.object(bandit_runner.subprocess, "run") as run:
            def complete(args, **kwargs):
                target = Path(args[-1])
                self.assertEqual(target.read_text(encoding="utf-8"), source)
                self.assertEqual(target.parent, Path(kwargs["cwd"]))
                return subprocess.CompletedProcess(args, 0, b'{"results":[],"errors":[]}')

            run.side_effect = complete
            self.assertEqual(bandit_runner.scan_python_source(source), [])

        args = run.call_args.args[0]
        project_root = Path(__file__).resolve().parents[2]
        self.assertEqual(args[0], str(project_root / ".venv" / "bin" / "bandit"))
        self.assertIs(run.call_args.kwargs["shell"], False)
        self.assertFalse(Path(args[-1]).parent.exists())

    def test_times_out_and_cleans_up(self) -> None:
        with patch.object(bandit_runner.subprocess, "run") as run:
            run.side_effect = subprocess.TimeoutExpired("bandit", 0.5)
            with self.assertRaises(bandit_runner.BanditTimeoutError):
                bandit_runner.scan_python_source("answer = 42\n", timeout=0.5)

        self.assertEqual(run.call_args.kwargs["timeout"], 0.5)
        self.assertFalse(Path(run.call_args.args[0][-1]).parent.exists())

    def test_rejects_failed_process_and_unusable_reports(self) -> None:
        cases = (
            (2, b"", "exited with status 2"),
            (0, b"not JSON", "malformed JSON"),
            (0, b"{}", "missing results or errors"),
            (0, b'{"results":[],"errors":[{"reason":"read failed"}]}', "reported an error"),
            (1, b'{"results":[],"errors":[]}', "disagrees with its report"),
            (1, b'{"results":[{}],"errors":[]}', "invalid finding"),
        )
        for status, stdout, expected_message in cases:
            with self.subTest(status=status, stdout=stdout):
                with patch.object(bandit_runner.subprocess, "run") as run:
                    run.return_value = subprocess.CompletedProcess(["bandit"], status, stdout)
                    with self.assertRaisesRegex(bandit_runner.BanditScanError, expected_message):
                        bandit_runner.scan_python_source("answer = 42\n")

    def test_reports_missing_executable(self) -> None:
        with patch.object(bandit_runner.subprocess, "run", side_effect=FileNotFoundError):
            with self.assertRaisesRegex(bandit_runner.BanditScanError, "prepare or run"):
                bandit_runner.scan_python_source("answer = 42\n")
