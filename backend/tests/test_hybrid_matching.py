import unittest
from dataclasses import replace
from itertools import permutations

from backend.app.analyzers.hybrid_matching import classify_pair, match_findings
from backend.app.analyzers.llm_reviewer import FindingWithEvidence
from backend.app.analyzers.models import Finding


class TestClassifyPair(unittest.TestCase):
    def setUp(self) -> None:
        self.bandit = Finding("Bandit rule", "Bandit report", "LOW", "MEDIUM", 1, "CWE-259", "bandit")
        self.llm = Finding("LLM label", "LLM report", "HIGH", "HIGH", 1, "CWE-798", "llm")

    def test_identical_cwe_on_same_line(self) -> None:
        llm = replace(self.llm, cwe_id="CWE-259")
        self.assertEqual(classify_pair(self.bandit, llm), "exact_cwe")

    def test_related_cwes_on_same_line(self) -> None:
        self.assertEqual(classify_pair(self.bandit, self.llm), "related_cwe")

    def test_related_cwes_in_reverse_order(self) -> None:
        bandit = replace(self.bandit, cwe_id="CWE-798")
        llm = replace(self.llm, cwe_id="CWE-259")
        self.assertEqual(classify_pair(bandit, llm), "related_cwe")

    def test_different_lines_are_ineligible(self) -> None:
        for cwe in ("CWE-259", "CWE-798"):
            with self.subTest(cwe=cwe):
                self.assertIsNone(classify_pair(self.bandit, replace(self.llm, line_number=2, cwe_id=cwe)))

    def test_unrelated_cwes_on_same_line(self) -> None:
        self.assertIsNone(classify_pair(self.bandit, replace(self.llm, cwe_id="CWE-89")))

    def test_missing_cwe_identifiers(self) -> None:
        for bandit_cwe, llm_cwe in ((None, "CWE-798"), ("CWE-259", None), (None, None)):
            with self.subTest(bandit_cwe=bandit_cwe, llm_cwe=llm_cwe):
                bandit = replace(self.bandit, cwe_id=bandit_cwe)
                llm = replace(self.llm, cwe_id=llm_cwe)
                self.assertIsNone(classify_pair(bandit, llm))


class TestMatchFindings(unittest.TestCase):
    def setUp(self) -> None:
        self.line = 'password = "sentra-demo-placeholder"'
        self.bandit = Finding(
            "hardcoded_password_string", "Bandit report", "LOW", "MEDIUM", 1, "CWE-259", "bandit"
        )
        self.llm = FindingWithEvidence(
            Finding("Hardcoded password placeholder", "LLM report", "HIGH", "HIGH", 1, "CWE-798", "llm"),
            self.line,
        )
        self.exact = replace(self.llm, finding=replace(self.llm.finding, cwe_id="CWE-259"))

    def test_preliminary_demo_preserves_original_reports(self) -> None:
        result = match_findings([self.bandit], [self.llm], source_lines=[self.line])
        (entry,) = result.entries
        self.assertEqual((entry.origin, entry.match_reason), ("shared", "related_cwe"))
        self.assertIs(entry.bandit, self.bandit)
        self.assertIs(entry.llm, self.llm)
        self.assertEqual(
            (entry.bandit.cwe_id, entry.bandit.severity, entry.bandit.confidence),
            ("CWE-259", "LOW", "MEDIUM"),
        )
        self.assertEqual(
            (entry.llm.finding.cwe_id, entry.llm.finding.severity, entry.llm.finding.confidence),
            ("CWE-798", "HIGH", "HIGH"),
        )
        self.assertEqual(entry.llm.evidence, self.line)
        self.assertEqual(result.matching_rule_version, "1.0.0")
        self.assertEqual(result.cwe_relationship_version, "1.0.0")

    def test_exact_match_takes_priority_and_reports_are_used_once(self) -> None:
        result = match_findings([self.bandit], [self.llm, self.exact], source_lines=[self.line])
        shared, unmatched = result.entries
        self.assertEqual((shared.origin, shared.match_reason), ("shared", "exact_cwe"))
        self.assertIs(shared.llm, self.exact)
        self.assertEqual(unmatched.origin, "llm_only")
        self.assertIs(unmatched.llm, self.llm)
        self.assertIsNone(unmatched.match_reason)

    def test_ambiguous_duplicates_are_preserved_without_a_weaker_match(self) -> None:
        for bandit, llm in (
            ([self.bandit], [self.exact, self.exact, self.llm]),
            ([self.bandit, self.bandit], [self.exact, self.llm]),
            ([self.bandit], [self.llm, self.llm]),
        ):
            with self.subTest(bandit_count=len(bandit), llm_count=len(llm)):
                result = match_findings(bandit, llm, source_lines=[self.line])
                self.assertEqual(
                    [entry.origin for entry in result.entries],
                    ["bandit_only"] * len(bandit) + ["llm_only"] * len(llm),
                )

    def test_missing_unrelated_and_different_line_findings_remain_unmatched(self) -> None:
        for cwe, line in ((None, 1), ("CWE-89", 1), ("CWE-798", 2)):
            with self.subTest(cwe=cwe, line=line):
                llm = replace(self.llm, finding=replace(self.llm.finding, cwe_id=cwe, line_number=line))
                result = match_findings([self.bandit], [llm], source_lines=[self.line, self.line])
                self.assertEqual([entry.origin for entry in result.entries], ["bandit_only", "llm_only"])

    def test_multiple_plausible_occurrences_on_one_line_remain_unmatched(self) -> None:
        for line, evidence in (
            ('password = "first"; other_password = "second"', 'other_password = "second"'),
            ('password = ("first", "second")', '"second"'),
            ("result = check() + check()", "check()"),
            ("password = 11211", "11"),
            ("other = 42", "password"),
        ):
            with self.subTest(line=line):
                llm = replace(self.exact, evidence=evidence)
                result = match_findings([self.bandit], [llm], source_lines=[line])
                self.assertEqual([entry.origin for entry in result.entries], ["bandit_only", "llm_only"])

    def test_input_order_does_not_change_result(self) -> None:
        source_lines = [self.line, "answer = 42"]
        bandit = [self.bandit, replace(self.bandit, line_number=2, cwe_id=None)]
        llm = [self.llm, self.exact, replace(self.llm, finding=replace(self.llm.finding, cwe_id=None))]
        expected = match_findings(bandit, llm, source_lines=source_lines)
        for bandit_order in permutations(bandit):
            for llm_order in permutations(llm):
                self.assertEqual(
                    match_findings(bandit_order, llm_order, source_lines=source_lines), expected
                )

    def test_empty_and_single_analyzer_results(self) -> None:
        for bandit, llm, origins in (
            ([], [], []),
            ([self.bandit], [], ["bandit_only"]),
            ([], [self.llm], ["llm_only"]),
        ):
            with self.subTest(origins=origins):
                result = match_findings(bandit, llm, source_lines=[self.line])
                self.assertEqual([entry.origin for entry in result.entries], origins)
