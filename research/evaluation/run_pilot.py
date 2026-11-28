"""Verify the frozen pilot, then optionally collect one capture per engine."""

import argparse
import ast
from collections.abc import Callable
from contextlib import closing
from dataclasses import asdict, dataclass
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
from time import perf_counter

from backend.app.analyzers.bandit_runner import scan_python_source
from backend.app.analyzers.hybrid_analyzer import BanditResult, run_bandit
from backend.app.analyzers.hybrid_matching import (
    CWE_PARENT_BY_CHILD, CWE_RELATIONSHIP_VERSION, MATCHING_RULE_VERSION, match_findings,
)
from backend.app.analyzers.llm_budget import (
    DEFAULT_LEDGER_PATH, DEFAULT_LIMIT_NANODOLLARS, estimate_request_cost_nanodollars,
)
from backend.app.analyzers.llm_prompt import PROMPT_VERSION, build_review_prompt
from backend.app.analyzers.llm_reviewer import (
    MAX_OUTPUT_TOKENS, MAX_SOURCE_BYTES, MODEL, REQUEST_TIMEOUT_SECONDS, ReviewResult,
    review_python_source,
)
from backend.app.analyzers.llm_schema import LLM_REVIEW_FORMAT
from backend.app.analyzers.models import Finding
from backend.app.api_models import ScanRequest

from .score import EvaluationCase, GroundTruthFinding, Prediction, SharedPrediction, score_cases


ROOT = Path(__file__).resolve().parents[2]
HELD_OUT = ROOT / "research/datasets/held_out"
LOCK = Path(__file__).with_name("pilot_lock.json")
JOURNAL = DEFAULT_LEDGER_PATH.with_name("sentra-12-case-pilot-v1.jsonl")
MODES = ("bandit", "llm", "hybrid")


@dataclass(frozen=True)
class PilotInput:
    case_id: str
    authority: str
    source: str
    labels: tuple[GroundTruthFinding, ...]
    cwe: str
    sha256: str
    reservation: int


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def checked_bytes(raw: bytes, expected: str) -> bytes:
    if digest(raw) != expected:
        raise ValueError("A frozen artifact failed hash verification.")
    return raw


def read_blob(repo: Path, revision: str, path: str) -> bytes:
    return subprocess.check_output(
        ["git", "-C", str(repo), "cat-file", "blob", f"{revision}:{path}"],
        stderr=subprocess.DEVNULL,
    )


def preflight(upstream: Path, oauthlib: Path) -> tuple[dict, list[PilotInput], dict]:
    """Read frozen inputs and the ledger without running either analyzer."""
    lock = json.loads(LOCK.read_bytes())
    for name, expected in lock["sha256"].items():
        checked_bytes((ROOT / name).read_bytes(), expected)
    bandit_version = subprocess.check_output(
        [str(ROOT / ".venv/bin/bandit"), "--version"], stderr=subprocess.DEVNULL, timeout=10,
    ).decode().splitlines()
    runtime = {
        "python": platform.python_version(), "bandit": version("bandit"), "openai": version("openai"),
        "model": MODEL, "prompt": PROMPT_VERSION, "matcher": MATCHING_RULE_VERSION,
        "cwe_relationships": CWE_RELATIONSHIP_VERSION, "output_tokens": MAX_OUTPUT_TOKENS,
        "timeout_seconds": REQUEST_TIMEOUT_SECONDS, "source_limit_bytes": MAX_SOURCE_BYTES,
    }
    if runtime != lock["runtime"] or bandit_version[0] != f'bandit {runtime["bandit"]}':
        raise ValueError("Installed runtime does not match the pilot lock.")
    manifest = json.loads((HELD_OUT / "pilot_manifest.json").read_bytes())
    if not manifest["frozen"] or len(manifest["cases"]) != lock["case_count"]:
        raise ValueError("Unexpected frozen case set.")

    benchmark = manifest["source"]
    for path, checksum in (("labels", "labels_sha256"), ("license", "license_sha256"),
                           ("scoring_config", "scoring_config_sha256")):
        checked_bytes(read_blob(upstream, benchmark["revision"], benchmark[f"{path}_path"]), benchmark[checksum])

    cases = []
    for entry in sorted(manifest["cases"], key=lambda case: case["case_id"]):
        if "submitted_path" in entry:
            raw = (HELD_OUT / entry["submitted_path"]).read_bytes()
            license_bytes = checked_bytes(
                read_blob(oauthlib, entry["revision"], entry["license_path"]), entry["license_sha256"],
            )
            original = checked_bytes(
                read_blob(oauthlib, entry["revision"], entry["path"]), entry["full_file_sha256"],
            )
            mapping = entry["line_mapping"]
            first, last = mapping["original_start"], mapping["original_end"]
            if (
                (HELD_OUT / entry["local_license_path"]).read_bytes() != license_bytes
                or raw != b"".join(original.splitlines(keepends=True)[first - 1:last])
                or mapping["submitted_start"] != 1
                or mapping["submitted_end"] != entry["lines"]
                or first != 1
                or last != entry["lines"]
            ):
                raise ValueError("The archived excerpt or its line mapping differs from upstream.")
        else:
            raw = read_blob(upstream, benchmark["revision"], entry["path"])
        checked_bytes(raw, entry["sha256"])
        source = ScanRequest(mode="bandit", source=raw.decode("utf-8")).source
        ast.parse(source, feature_version=(3, 11))
        if len(raw) != entry["bytes"] or len(source.splitlines()) != entry["lines"]:
            raise ValueError("A frozen input has unexpected byte or line counts.")
        labels = tuple(
            GroundTruthFinding(f'CWE-{label["cwe"]}', tuple(map(tuple, label["spans"])))
            for label in entry["findings"]
        )
        prompt = build_review_prompt(source)
        reserve = estimate_request_cost_nanodollars(
            instructions=prompt.instructions, source_input=prompt.input,
            response_format=LLM_REVIEW_FORMAT, max_output_tokens=MAX_OUTPUT_TOKENS,
        )
        cases.append(PilotInput(
            entry["case_id"], entry["label_authority"], source, labels,
            f'CWE-{entry["cwe_under_test"]}', entry["sha256"], reserve,
        ))

    with closing(sqlite3.connect(f"{DEFAULT_LEDGER_PATH.as_uri()}?mode=ro", uri=True, timeout=5)) as ledger:
        if ledger.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise ValueError("The spending ledger failed its integrity check.")
        accounted = ledger.execute("SELECT COALESCE(SUM(COALESCE(actual, reserved)), 0) FROM reservations").fetchone()[0]
    estimated = sum(case.reservation for case in cases)
    remaining = DEFAULT_LIMIT_NANODOLLARS - accounted
    if estimated > min(remaining, lock["planning_ceiling_nanodollars"]):
        raise ValueError("The planned reservations exceed the available budget.")
    commit = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"]).decode().strip()
    return lock, cases, {
        "case_count": len(cases), "planned_bandit_scans": len(cases), "planned_api_requests": len(cases),
        "estimated_reservation_nanodollars": estimated,
        "planning_ceiling_nanodollars": lock["planning_ceiling_nanodollars"],
        "ledger_remaining_nanodollars": remaining, "runtime": runtime, "checkout_commit": commit,
        "journal_exists": JOURNAL.exists(),
    }


def capture_case(
    case: PilotInput, *,
    bandit_scan: Callable[[str], list[Finding]],
    llm_review: Callable[[str], ReviewResult],
    record: Callable[[dict], None],
) -> tuple[dict, dict[str, EvaluationCase]]:
    bandit: BanditResult = run_bandit(case.source, bandit_scan)
    record({"event": "bandit_result", "case_id": case.case_id, "result": asdict(bandit)})
    record({"event": "llm_attempt_started", "case_id": case.case_id})
    llm_started = perf_counter()
    try:
        llm = llm_review(case.source)
    except Exception:
        llm = None
    llm_wall = perf_counter() - llm_started
    record({"event": "llm_result", "case_id": case.case_id,
            "result": asdict(llm) if llm is not None else {"outcome": "execution_error"},
            "wall_seconds": llm_wall})

    bandit_ok = bandit.outcome == "success"
    llm_ok = llm is not None and llm.outcome == "success"
    bandit_findings = (bandit.findings or ()) if bandit_ok else ()
    llm_findings = llm.findings if llm_ok else ()
    started = perf_counter()
    source_lines = build_review_prompt(case.source).source_lines if bandit_findings and llm_findings else ()
    matching = match_findings(bandit_findings, llm_findings, source_lines=source_lines)
    matching_seconds = perf_counter() - started
    hybrid_outcome = "complete" if bandit_ok and llm_ok else "partial" if bandit_ok or llm_ok else "failed"

    merged: list[Prediction] = []
    for entry in matching.entries:
        if entry.bandit is not None and entry.llm is not None:
            merged.append(SharedPrediction(entry.bandit, entry.llm.finding))
        elif entry.bandit is not None:
            merged.append(entry.bandit)
        elif entry.llm is not None:
            merged.append(entry.llm.finding)
    llm_seconds = llm.latency_seconds if llm is not None else llm_wall
    evaluation = {
        "bandit": EvaluationCase(case.case_id, "complete" if bandit_ok else "failed", case.labels, bandit_findings),
        "llm": EvaluationCase(case.case_id, "complete" if llm_ok else "failed", case.labels,
                              tuple(report.finding for report in llm_findings)),
        "hybrid": EvaluationCase(case.case_id, hybrid_outcome, case.labels, tuple(merged)),
    }
    hybrid = {
        "outcome": hybrid_outcome,
        "matching": asdict(matching),
        "matching_overhead_seconds": matching_seconds,
        "reconstructed_latency_seconds": bandit.latency_seconds + llm_seconds + matching_seconds,
    }
    record({"event": "hybrid_result", "case_id": case.case_id, "result": hybrid})
    return {"bandit": bandit.latency_seconds, "llm": llm_seconds,
            "hybrid_reconstructed": hybrid["reconstructed_latency_seconds"]}, evaluation


def summarize(captures: list[tuple[PilotInput, dict[str, EvaluationCase]]], lock: dict) -> dict:
    """Compare the common completed cases within each frozen label stratum."""
    scope = {case.cwe for case, _ in captures}
    for child, parent in CWE_PARENT_BY_CHILD.items():
        if {child, parent} & scope:
            scope.update((child, parent))

    def in_scope(prediction: Prediction) -> bool:
        findings = (prediction.bandit, prediction.llm) if isinstance(prediction, SharedPrediction) else (prediction,)
        return any(finding.cwe_id is None or finding.cwe_id in scope for finding in findings)

    strata = {}
    for authority in lock["experiment"]["label_authorities"]:
        rows = [modes for case, modes in captures if case.authority == authority]
        cohort = sorted(modes["hybrid"].case_id for modes in rows
                        if all(result.outcome == "complete" for result in modes.values()))
        mode_scores = {}
        for mode in MODES:
            included = []
            excluded = {}
            for row in rows:
                result = row[mode]
                predictions = tuple(prediction for prediction in result.predictions if in_scope(prediction))
                included.append(EvaluationCase(result.case_id, result.outcome, result.labels, predictions))
                removed = [asdict(prediction) for prediction in result.predictions if not in_scope(prediction)]
                if removed:
                    excluded[result.case_id] = removed
            scores = {}
            for scoring_mode in lock["experiment"]["scoring_modes"]:
                score = score_cases(included, cohort=cohort, mode=scoring_mode)
                scores[scoring_mode] = {
                    **asdict(score), "precision": score.precision, "recall": score.recall,
                    "f1": score.f1, "case_false_positive_rate": score.false_positive_rate,
                    "coverage": score.coverage,
                }
            mode_scores[mode] = {"scores": scores, "excluded_predictions": excluded}
        strata[authority] = {"common_completed_case_ids": cohort, "modes": mode_scores}
    return strata


def execute(lock: dict, cases: list[PilotInput], preflight_report: dict, *, journal: Path,
            bandit_scan: Callable[[str], list[Finding]], llm_review: Callable[[str], ReviewResult]) -> None:
    """Claim a single experiment journal and durably record each attempt before invoking it."""
    with os.fdopen(os.open(journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
        def record(event: dict) -> None:
            handle.write(json.dumps(event, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

        record({"event": "run_started", "lock": lock, "preflight": preflight_report,
                "case_hashes": {case.case_id: case.sha256 for case in cases}})
        directory_fd = os.open(journal.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        captures = []
        timings = {}
        for case in cases:
            timings[case.case_id], modes = capture_case(
                case, bandit_scan=bandit_scan, llm_review=llm_review, record=record,
            )
            captures.append((case, modes))
        record({"event": "run_completed", "per_case_latency_seconds": timings,
                "metrics_by_authority": summarize(captures, lock)})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owasp-repo", required=True, type=Path)
    parser.add_argument("--oauthlib-repo", required=True, type=Path)
    parser.add_argument("--execute", action="store_true", help="Make the approved one-time API calls.")
    args = parser.parse_args()
    try:
        lock, cases, report = preflight(args.owasp_repo, args.oauthlib_repo)
        print(json.dumps(report, indent=2))
        if args.execute:
            if not os.getenv("OPENAI_API_KEY", "").strip():
                parser.exit(1, "OPENAI_API_KEY is required in the current terminal.\n")
            execute(lock, cases, report, journal=JOURNAL, bandit_scan=scan_python_source,
                    llm_review=review_python_source)
            print(f"Results saved to {JOURNAL}")
    except FileExistsError:
        parser.exit(1, "The pilot journal already exists. Inspect it before authorizing any further work.\n")
    except (OSError, ValueError, sqlite3.Error, SyntaxError, subprocess.SubprocessError):
        parser.exit(1, "Pilot preparation or execution failed. Inspect local artifacts before proceeding.\n")


if __name__ == "__main__":
    main()
