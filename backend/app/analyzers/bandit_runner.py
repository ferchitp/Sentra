import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from .bandit_parser import parse_bandit_finding
from .models import Finding


_BANDIT = Path(__file__).resolve().parents[3] / ".venv" / "bin" / "bandit"


class BanditScanError(RuntimeError):
    """Bandit could not complete a scan or produce a usable report."""


class BanditTimeoutError(BanditScanError):
    """Bandit exceeded the scan timeout."""


class InvalidPythonSourceError(BanditScanError):
    """Bandit could not parse the submitted Python source."""


def scan_python_source(source: str, *, timeout: float = 10.0) -> list[Finding]:
    """Scan source text and return findings, or raise BanditScanError."""
    try:
        with TemporaryDirectory(prefix="sentra-bandit-") as directory:
            source_path = Path(directory) / "submission.py"
            source_path.write_bytes(source.encode("utf-8"))
            completed = subprocess.run(
                [str(_BANDIT), "-f", "json", "--ignore-nosec", str(source_path)],
                cwd=directory,
                shell=False,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
    except subprocess.TimeoutExpired as exc:
        raise BanditTimeoutError(f"Bandit exceeded the {timeout:g}-second timeout.") from exc
    except (OSError, UnicodeEncodeError) as exc:
        raise BanditScanError("Could not prepare or run the Bandit scan.") from exc

    if completed.returncode not in (0, 1):
        raise BanditScanError(f"Bandit exited with status {completed.returncode}.")

    try:
        report = json.loads(completed.stdout)
    except (ValueError, RecursionError) as exc:
        raise BanditScanError("Bandit returned malformed JSON.") from exc

    if not isinstance(report, dict):
        raise BanditScanError("Bandit returned an invalid report.")
    results = report.get("results")
    errors = report.get("errors")
    if not isinstance(results, list) or not isinstance(errors, list):
        raise BanditScanError("Bandit's report is missing results or errors.")
    if errors:
        if any(
            isinstance(error, dict)
            and error.get("reason") == "syntax error while parsing AST from file"
            for error in errors
        ):
            raise InvalidPythonSourceError("Bandit could not parse the submitted Python.")
        raise BanditScanError("Bandit reported an error while scanning the submission.")

    if bool(results) != (completed.returncode == 1):
        raise BanditScanError("Bandit's exit status disagrees with its report.")

    try:
        return [parse_bandit_finding(result) for result in results]
    except (KeyError, TypeError) as exc:
        raise BanditScanError("Bandit returned an invalid finding.") from exc
