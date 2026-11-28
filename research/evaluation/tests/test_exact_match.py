import unittest

from backend.app.analyzers.models import Finding
from research.evaluation.score import GroundTruthFinding, matches_exact, matches_shared_exact


def prediction(cwe: str | None, line: int, source: str = "bandit") -> Finding:
    return Finding("Fixture", "Synthetic report", "LOW", "MEDIUM", line, cwe, source)


class TestExactMatch(unittest.TestCase):
    label = GroundTruthFinding("CWE-259", ((6, 8), (12, 12)))

    def test_requires_exact_cwe_equality(self) -> None:
        self.assertTrue(matches_exact(prediction("CWE-259", 7), self.label))
        self.assertFalse(matches_exact(prediction("CWE-798", 7), self.label))

    def test_checks_inclusive_boundaries_and_alternate_span(self) -> None:
        for line, expected in ((5, False), (6, True), (8, True), (9, False), (12, True), (13, False)):
            with self.subTest(line=line):
                self.assertEqual(matches_exact(prediction("CWE-259", line), self.label), expected)

    def test_missing_cwe_cannot_match(self) -> None:
        self.assertFalse(matches_exact(prediction(None, 7), self.label))

    def test_shared_finding_can_match_through_either_original(self) -> None:
        for bandit_cwe, llm_cwe in (("CWE-259", "CWE-798"), ("CWE-798", "CWE-259")):
            with self.subTest(bandit_cwe=bandit_cwe, llm_cwe=llm_cwe):
                self.assertTrue(matches_shared_exact(
                    prediction(bandit_cwe, 7), prediction(llm_cwe, 7, "llm"), self.label
                ))

    def test_shared_finding_cannot_mix_cwe_and_line_from_different_reports(self) -> None:
        self.assertFalse(matches_shared_exact(
            prediction("CWE-259", 9), prediction("CWE-798", 7, "llm"), self.label
        ))
