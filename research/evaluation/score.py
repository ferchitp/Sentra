"""Score recorded analyzer findings without scanning or executing source."""

from collections import deque
from collections.abc import Collection, Sequence
from dataclasses import dataclass, replace
from typing import Literal

from backend.app.analyzers.hybrid_matching import CWE_PARENT_BY_CHILD
from backend.app.analyzers.models import Finding


ScoringMode = Literal["exact", "related"]
ScanOutcome = Literal["complete", "partial", "failed"]


@dataclass(frozen=True)
class GroundTruthFinding:
    cwe_id: str
    line_spans: tuple[tuple[int, int], ...]



def matches_exact(finding: Finding, label: GroundTruthFinding) -> bool:
    """Check the CWE and inclusive source spans for one original report."""

    if finding.cwe_id is None:
        return False

    if finding.cwe_id != label.cwe_id:
        return False

    for start, end in label.line_spans:
        if start <= finding.line_number <= end:
            return True

    return False


def matches_shared_exact(
    bandit: Finding, llm: Finding, label: GroundTruthFinding
) -> bool:
    """Credit a shared entry once if either original independently matches."""
    return matches_exact(bandit, label) or matches_exact(llm, label)


@dataclass(frozen=True)
class SharedPrediction:
    bandit: Finding
    llm: Finding


Prediction = Finding | SharedPrediction


@dataclass(frozen=True)
class EvaluationCase:
    case_id: str
    outcome: ScanOutcome
    labels: tuple[GroundTruthFinding, ...]
    predictions: tuple[Prediction, ...]


@dataclass(frozen=True)
class Score:
    mode: ScoringMode
    true_positives: int
    false_positives: int
    false_negatives: int
    total_cases: int
    complete_cases: int
    partial_cases: int
    failed_cases: int
    scored_cases: int
    negative_cases: int
    false_positive_cases: int

    @property
    def precision(self) -> float | None:
        return _ratio(self.true_positives, self.true_positives + self.false_positives)

    @property
    def recall(self) -> float | None:
        return _ratio(self.true_positives, self.true_positives + self.false_negatives)

    @property
    def f1(self) -> float | None:
        return _ratio(2 * self.true_positives, 2 * self.true_positives + self.false_positives + self.false_negatives)

    @property
    def false_positive_rate(self) -> float | None:
        return _ratio(self.false_positive_cases, self.negative_cases)

    @property
    def coverage(self) -> float | None:
        return _ratio(self.scored_cases, self.total_cases)


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _matches(prediction: Prediction, label: GroundTruthFinding, mode: ScoringMode) -> bool:
    if mode == "exact":
        if isinstance(prediction, SharedPrediction):
            return matches_shared_exact(prediction.bandit, prediction.llm, label)
        return matches_exact(prediction, label)

    originals = (prediction.bandit, prediction.llm) if isinstance(prediction, SharedPrediction) else (prediction,)
    for finding in originals:
        if matches_exact(finding, label):
            return True
        cwe = finding.cwe_id
        if cwe is not None and (
            CWE_PARENT_BY_CHILD.get(cwe) == label.cwe_id or CWE_PARENT_BY_CHILD.get(label.cwe_id) == cwe
        ) and matches_exact(finding, replace(label, cwe_id=cwe)):
            return True
    return False


def _maximum_matches(edges: list[list[int]]) -> int:
    """Augment the pairing whenever an unpaired report can reach a free label."""
    report_for_label: dict[int, int] = {}
    label_for_report: dict[int, int] = {}
    for start in range(len(edges)):
        pending = deque([start])
        reached_labels: dict[int, int] = {}
        while pending:
            report = pending.popleft()
            for label in edges[report]:
                if label in reached_labels:
                    continue
                reached_labels[label] = report
                incumbent = report_for_label.get(label)
                if incumbent is None:
                    # Walk backward, reassigning each report encountered.
                    free_label: int | None = label
                    while free_label is not None:
                        moved_report = reached_labels[free_label]
                        previous = label_for_report.get(moved_report)
                        label_for_report[moved_report] = free_label
                        report_for_label[free_label] = moved_report
                        free_label = previous
                    pending.clear()
                    break
                pending.append(incumbent)
    return len(report_for_label)


def score_cases(
    cases: Sequence[EvaluationCase],
    *,
    mode: ScoringMode = "exact",
    cohort: Collection[str] | None = None,
) -> Score:
    """Score completed cases, optionally restricted to a shared completed cohort."""
    if mode not in ("exact", "related"):
        raise ValueError("Unknown scoring mode.")
    case_ids = {case.case_id for case in cases}
    if len(case_ids) != len(cases):
        raise ValueError("Case IDs must be unique within an evaluation.")
    counts: dict[ScanOutcome, int] = {"complete": 0, "partial": 0, "failed": 0}
    for case in cases:
        if case.outcome not in counts:
            raise ValueError("Unknown scan outcome.")
        counts[case.outcome] += 1
    complete_ids = {case.case_id for case in cases if case.outcome == "complete"}
    selected = complete_ids if cohort is None else set(cohort)
    if not selected <= complete_ids:
        raise ValueError("The scoring cohort must contain only known, completed cases.")

    tp = fp = fn = negatives = flagged_negatives = 0
    for case in cases:
        if case.case_id not in selected:
            continue
        edges = [
            [index for index, label in enumerate(case.labels) if _matches(prediction, label, mode)]
            for prediction in case.predictions
        ]
        matches = _maximum_matches(edges)
        tp += matches
        fp += len(case.predictions) - matches
        fn += len(case.labels) - matches
        if not case.labels:
            negatives += 1
            flagged_negatives += bool(case.predictions)

    return Score(
        mode=mode,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        total_cases=len(cases),
        complete_cases=counts["complete"],
        partial_cases=counts["partial"],
        failed_cases=counts["failed"],
        scored_cases=len(selected),
        negative_cases=negatives,
        false_positive_cases=flagged_negatives,
    )
