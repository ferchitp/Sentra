from collections.abc import Callable, Sequence
from dataclasses import dataclass
from time import perf_counter
from typing import Literal

from .bandit_runner import (
    BanditScanError,
    BanditTimeoutError,
    InvalidPythonSourceError,
    scan_python_source,
)
from .hybrid_matching import MatchingResult, match_findings
from .llm_prompt import build_review_prompt
from .llm_reviewer import MAX_SOURCE_BYTES, ReviewResult, review_python_source
from .models import Finding


@dataclass(frozen=True)
class BanditResult:
    outcome: Literal["success", "timeout", "invalid_source", "scanner_error", "execution_error"]
    latency_seconds: float
    findings: tuple[Finding, ...] | None = None


@dataclass(frozen=True)
class HybridResult:
    outcome: Literal["complete", "partial", "failed"]
    latency_seconds: float
    matching: MatchingResult
    bandit: BanditResult | None = None
    llm: ReviewResult | None = None
    llm_latency_seconds: float | None = None
    llm_failure: Literal["execution_error"] | None = None
    input_error: Literal["invalid_source", "source_too_large"] | None = None


def _run_bandit(source: str, scan: Callable[[str], Sequence[Finding]]) -> BanditResult:
    started = perf_counter()
    try:
        findings = tuple(scan(source))
    except BanditTimeoutError:
        return BanditResult("timeout", perf_counter() - started)
    except InvalidPythonSourceError:
        return BanditResult("invalid_source", perf_counter() - started)
    except BanditScanError:
        return BanditResult("scanner_error", perf_counter() - started)
    except Exception:
        # Isolate unexpected engine errors without exposing their contents.
        return BanditResult("execution_error", perf_counter() - started)
    return BanditResult("success", perf_counter() - started, findings)


def analyze_python_source(
    source: str,
    *,
    bandit_scan: Callable[[str], Sequence[Finding]] = scan_python_source,
    llm_review: Callable[[str], ReviewResult] = review_python_source,
) -> HybridResult:
    """Run independent analyzers and match their successful reports locally."""
    started = perf_counter()
    input_error: Literal["invalid_source", "source_too_large"] | None = None
    if not isinstance(source, str):
        input_error = "invalid_source"
    else:
        try:
            if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
                input_error = "source_too_large"
        except UnicodeEncodeError:
            input_error = "invalid_source"
    if input_error is not None:
        return HybridResult(
            "failed", perf_counter() - started, MatchingResult(()), input_error=input_error
        )

    bandit = _run_bandit(source, bandit_scan)
    llm_started = perf_counter()
    llm_failure: Literal["execution_error"] | None = None
    try:
        llm = llm_review(source)
    except Exception:
        llm = None
        llm_failure = "execution_error"
    llm_elapsed = perf_counter() - llm_started

    bandit_succeeded = bandit.outcome == "success"
    llm_succeeded = llm is not None and llm.outcome == "success"
    outcome: Literal["complete", "partial", "failed"]
    if bandit_succeeded and llm_succeeded:
        outcome = "complete"
    elif bandit_succeeded or llm_succeeded:
        outcome = "partial"
    else:
        outcome = "failed"

    llm_findings = llm.findings if llm is not None and llm_succeeded else ()
    source_lines = build_review_prompt(source).source_lines if bandit.findings and llm_findings else ()
    matching = match_findings(
        bandit.findings or (),
        llm_findings,
        source_lines=source_lines,
    )
    return HybridResult(
        outcome=outcome,
        latency_seconds=perf_counter() - started,
        matching=matching,
        bandit=bandit,
        llm=llm,
        llm_latency_seconds=llm_elapsed,
        llm_failure=llm_failure,
    )
