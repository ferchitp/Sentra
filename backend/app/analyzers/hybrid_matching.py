import ast
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

from .models import Finding

if TYPE_CHECKING:
    from .llm_reviewer import FindingWithEvidence


CWE_RELATIONSHIP_VERSION = "1.0.0"
MATCHING_RULE_VERSION = "1.0.0"

# Curated child-to-parent relationships for pair eligibility.
# https://cwe.mitre.org/data/definitions/259.html
CWE_PARENT_BY_CHILD = MappingProxyType({"CWE-259": "CWE-798"})

MatchReason = Literal["exact_cwe", "related_cwe"]
PairClassification = MatchReason | None


def classify_pair(bandit_finding: Finding, llm_finding: Finding) -> PairClassification:
    """Classify two standalone findings as eligible for later matching."""
    bandit_cwe = bandit_finding.cwe_id
    llm_cwe = llm_finding.cwe_id

    # Check if the findings are on different lines
    if bandit_finding.line_number != llm_finding.line_number:
        return None

    # Check for missing CWE identifiers
    if bandit_cwe is None or llm_cwe is None:
        return None

    # Check for an exact CWE match
    if bandit_cwe == llm_cwe:
        return "exact_cwe"

    # Check for related CWE identifiers
    if (
        CWE_PARENT_BY_CHILD.get(bandit_cwe) == llm_cwe
        or CWE_PARENT_BY_CHILD.get(llm_cwe) == bandit_cwe
    ):
        return "related_cwe"

    # No eligible match
    return None


@dataclass(frozen=True)
class CombinedFinding:
    origin: Literal["bandit_only", "llm_only", "shared"]
    bandit: Finding | None = None
    llm: "FindingWithEvidence | None" = None
    match_reason: MatchReason | None = None


@dataclass(frozen=True)
class MatchingResult:
    entries: tuple[CombinedFinding, ...]
    matching_rule_version: str = MATCHING_RULE_VERSION
    cwe_relationship_version: str = CWE_RELATIONSHIP_VERSION


def _finding_key(finding: Finding) -> tuple[int, str, str, str, str, str, str]:
    return (
        finding.line_number,
        finding.cwe_id or "",
        finding.vulnerability_name,
        finding.description,
        finding.severity,
        finding.confidence,
        finding.analysis_source,
    )


def _candidate_lines(source_lines: Sequence[str]) -> set[int]:
    """Identify simple statement lines without executing submitted code."""
    try:
        tree = ast.parse("\n".join(source_lines))
    except (SyntaxError, ValueError, RecursionError):
        return set()

    statements: Counter[int] = Counter()
    calls: Counter[int] = Counter()
    literals: Counter[int] = Counter()
    stores: Counter[int] = Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            statements[node.lineno] += 1
        elif isinstance(node, ast.Call):
            calls[node.lineno] += 1
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            literals[node.lineno] += 1
        elif isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)) and isinstance(
            node.ctx, ast.Store
        ):
            stores[node.lineno] += 1

    return {
        line
        for line, count in statements.items()
        if count == 1 and calls[line] <= 1 and literals[line] <= 1 and stores[line] <= 1
    }


def _unique_pairs(edges: list[tuple[int, int]]) -> dict[int, int]:
    bandit_counts = Counter(left for left, _ in edges)
    llm_counts = Counter(right for _, right in edges)
    return {
        left: right
        for left, right in edges
        if bandit_counts[left] == 1 and llm_counts[right] == 1
    }


def match_findings(
    bandit_findings: Sequence[Finding],
    llm_findings: Sequence["FindingWithEvidence"],
    *,
    source_lines: Sequence[str],
) -> MatchingResult:
    """Pair eligible reports conservatively and retain every original report."""
    bandit = sorted(bandit_findings, key=_finding_key)
    llm = sorted(llm_findings, key=lambda item: (*_finding_key(item.finding), item.evidence))
    candidate_lines = _candidate_lines(source_lines) if bandit and llm else set()
    llm_by_line: dict[int, list[int]] = defaultdict(list)
    for index, item in enumerate(llm):
        line_number = item.finding.line_number
        if line_number in candidate_lines:
            line = source_lines[line_number - 1]
            first_position = line.find(item.evidence)
            if item.evidence.strip() and first_position >= 0 and first_position == line.rfind(item.evidence):
                llm_by_line[line_number].append(index)

    exact_edges = []
    related_edges = []
    for left, finding in enumerate(bandit):
        for right in llm_by_line[finding.line_number]:
            reason = classify_pair(finding, llm[right].finding)
            if reason == "exact_cwe":
                exact_edges.append((left, right))
            elif reason == "related_cwe":
                related_edges.append((left, right))

    # An unresolved exact candidate also blocks a weaker match for that report.
    exact_left = {left for left, _ in exact_edges}
    exact_right = {right for _, right in exact_edges}
    exact_pairs = _unique_pairs(exact_edges)
    related_pairs = _unique_pairs([
        (left, right)
        for left, right in related_edges
        if left not in exact_left and right not in exact_right
    ])
    paired_llm = set(exact_pairs.values()) | set(related_pairs.values())

    entries = []
    for left, finding in enumerate(bandit):
        if left in exact_pairs:
            entries.append(CombinedFinding("shared", finding, llm[exact_pairs[left]], "exact_cwe"))
        elif left in related_pairs:
            entries.append(CombinedFinding("shared", finding, llm[related_pairs[left]], "related_cwe"))
        else:
            entries.append(CombinedFinding("bandit_only", bandit=finding))
    entries.extend(
        CombinedFinding("llm_only", llm=item)
        for right, item in enumerate(llm)
        if right not in paired_llm
    )
    return MatchingResult(tuple(entries))
