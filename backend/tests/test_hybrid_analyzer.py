import unittest
from dataclasses import replace
from unittest.mock import Mock

from backend.app.analyzers.bandit_runner import (
    BanditScanError,
    BanditTimeoutError,
    InvalidPythonSourceError,
)
from backend.app.analyzers.hybrid_analyzer import analyze_python_source
from backend.app.analyzers.hybrid_matching import CWE_RELATIONSHIP_VERSION, MATCHING_RULE_VERSION
from backend.app.analyzers.llm_prompt import PROMPT_VERSION
from backend.app.analyzers.llm_reviewer import MODEL, FindingWithEvidence, ReviewResult, TokenUsage
from backend.app.analyzers.models import Finding


class TestHybridAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.line = 'password = "sentra-demo-placeholder"'
        self.source = self.line + "\r\n"
        self.bandit_finding = Finding(
            "hardcoded_password_string", "Bandit report", "LOW", "MEDIUM", 1, "CWE-259", "bandit"
        )
        self.llm_finding = FindingWithEvidence(
            Finding("Hardcoded password", "LLM report", "HIGH", "HIGH", 1, "CWE-798", "llm"),
            self.line,
        )
        self.llm_result = ReviewResult(
            outcome="success",
            latency_seconds=2.645,
            findings=(self.llm_finding,),
            returned_model=MODEL,
            usage=TokenUsage(296, 103, 0),
            estimated_cost_nanodollars=6_224_250,
            reported_cost_nanodollars=685_500,
        )
        self.bandit = Mock(return_value=[self.bandit_finding])
        self.llm = Mock(return_value=self.llm_result)

    def analyze(self):
        return analyze_python_source(self.source, bandit_scan=self.bandit, llm_review=self.llm)

    def test_complete_shared_scan_preserves_disagreements_and_metadata(self) -> None:
        result = self.analyze()
        self.bandit.assert_called_once_with(self.source)
        self.llm.assert_called_once_with(self.source)
        self.assertEqual(result.outcome, "complete")
        self.assertEqual(result.bandit.outcome, "success")
        self.assertEqual(result.bandit.findings, (self.bandit_finding,))
        self.assertIs(result.llm, self.llm_result)
        (entry,) = result.matching.entries
        self.assertEqual((entry.origin, entry.match_reason), ("shared", "related_cwe"))
        self.assertIs(entry.bandit, self.bandit_finding)
        self.assertIs(entry.llm, self.llm_finding)
        self.assertEqual(result.matching.matching_rule_version, MATCHING_RULE_VERSION)
        self.assertEqual(result.matching.cwe_relationship_version, CWE_RELATIONSHIP_VERSION)
        self.assertEqual(result.llm.prompt_version, PROMPT_VERSION)
        self.assertEqual((result.llm.requested_model, result.llm.returned_model), (MODEL, MODEL))
        self.assertEqual(result.llm.usage, TokenUsage(296, 103, 0))
        self.assertEqual(result.llm.estimated_cost_nanodollars, 6_224_250)
        self.assertEqual(result.llm.reported_cost_nanodollars, 685_500)
        self.assertEqual(result.llm.latency_seconds, 2.645)
        self.assertGreaterEqual(result.bandit.latency_seconds, 0)
        self.assertGreaterEqual(result.llm_latency_seconds, 0)
        self.assertGreaterEqual(
            result.latency_seconds, result.bandit.latency_seconds + result.llm_latency_seconds
        )

    def test_unrelated_reports_stay_separate(self) -> None:
        other = replace(self.llm_finding, finding=replace(self.llm_finding.finding, cwe_id="CWE-89"))
        self.llm.return_value = replace(self.llm_result, findings=(other,))
        result = self.analyze()
        self.assertEqual(result.outcome, "complete")
        bandit, llm = result.matching.entries
        self.assertEqual((bandit.origin, llm.origin), ("bandit_only", "llm_only"))
        self.assertIs(bandit.bandit, self.bandit_finding)
        self.assertIs(llm.llm, other)

    def test_two_successful_empty_scans(self) -> None:
        self.bandit.return_value = []
        self.llm.return_value = replace(self.llm_result, findings=())
        result = self.analyze()
        self.assertEqual(result.outcome, "complete")
        self.assertEqual(result.bandit.findings, ())
        self.assertEqual(result.llm.findings, ())
        self.assertEqual(result.matching.entries, ())

    def test_bandit_failures_preserve_successful_llm_findings(self) -> None:
        for error, outcome in (
            (BanditTimeoutError, "timeout"),
            (InvalidPythonSourceError, "invalid_source"),
            (BanditScanError, "scanner_error"),
            (RuntimeError, "execution_error"),
        ):
            with self.subTest(error=error):
                self.bandit.side_effect = error("private engine details")
                self.llm.reset_mock()
                result = self.analyze()
                self.llm.assert_called_once_with(self.source)
                self.assertEqual(result.outcome, "partial")
                self.assertEqual(result.bandit.outcome, outcome)
                self.assertIsNone(result.bandit.findings)
                self.assertNotIn("private engine details", repr(result))
                (entry,) = result.matching.entries
                self.assertEqual(entry.origin, "llm_only")

    def test_llm_failures_preserve_successful_bandit_findings(self) -> None:
        for outcome in ("api_error", "timeout", "budget_exhausted"):
            with self.subTest(outcome=outcome):
                llm = replace(self.llm_result, outcome=outcome, findings=())
                self.llm.return_value = llm
                result = self.analyze()
                self.assertEqual(result.outcome, "partial")
                self.assertIs(result.llm, llm)
                (entry,) = result.matching.entries
                self.assertEqual(entry.origin, "bandit_only")

    def test_unexpected_llm_exception_preserves_bandit_findings(self) -> None:
        self.llm.side_effect = RuntimeError("private engine details")
        result = self.analyze()
        self.assertEqual(result.outcome, "partial")
        self.assertIsNone(result.llm)
        self.assertEqual(result.llm_failure, "execution_error")
        self.assertGreaterEqual(result.llm_latency_seconds, 0)
        self.assertNotIn("private engine details", repr(result))
        self.assertEqual(result.matching.entries[0].origin, "bandit_only")

    def test_both_failed_is_distinct_from_empty_success(self) -> None:
        self.bandit.side_effect = BanditScanError("scanner failed")
        self.llm.return_value = ReviewResult("api_error", latency_seconds=0.3)
        result = self.analyze()
        self.assertEqual(result.outcome, "failed")
        self.assertEqual(result.bandit.outcome, "scanner_error")
        self.assertIsNone(result.bandit.findings)
        self.assertEqual(result.llm.outcome, "api_error")
        self.assertEqual(result.matching.entries, ())

    def test_partial_scan_can_have_no_findings_from_successful_engine(self) -> None:
        self.bandit.return_value = []
        self.llm.return_value = ReviewResult("budget_exhausted", latency_seconds=0.1)
        result = self.analyze()
        self.assertEqual(result.outcome, "partial")
        self.assertEqual(result.matching.entries, ())
        self.assertEqual(result.bandit.findings, ())
        self.assertEqual(result.llm.outcome, "budget_exhausted")

    def test_input_limit_is_checked_before_either_engine_runs(self) -> None:
        for source, error in (("é" * 8193, "source_too_large"), ("\ud800", "invalid_source")):
            with self.subTest(error=error):
                result = analyze_python_source(source, bandit_scan=self.bandit, llm_review=self.llm)
                self.assertEqual((result.outcome, result.input_error), ("failed", error))
                self.assertIsNone(result.bandit)
                self.assertIsNone(result.llm)
        self.bandit.assert_not_called()
        self.llm.assert_not_called()
        exact_limit = "#" + "a" * 16_383
        result = analyze_python_source(exact_limit, bandit_scan=self.bandit, llm_review=self.llm)
        self.assertEqual(result.outcome, "complete")
        self.bandit.assert_called_once_with(exact_limit)
        self.llm.assert_called_once_with(exact_limit)

    def test_real_bandit_with_offline_llm_response(self) -> None:
        result = analyze_python_source(self.source, llm_review=self.llm)
        self.assertEqual(result.outcome, "complete")
        (entry,) = result.matching.entries
        self.assertEqual((entry.origin, entry.match_reason), ("shared", "related_cwe"))
        self.llm.assert_called_once_with(self.source)
