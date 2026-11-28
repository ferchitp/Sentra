"""Mocked tests for the single-capture pilot and its no-replay journal."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from backend.app.analyzers.llm_reviewer import FindingWithEvidence, ReviewResult, TokenUsage
from backend.app.analyzers.models import Finding
from research.evaluation.run_pilot import PilotInput, capture_case, checked_bytes, digest, execute, summarize
from research.evaluation.score import GroundTruthFinding


LOCK = {"experiment": {
    "label_authorities": ["benchmark_defined", "independently_verified_real_world"],
    "scoring_modes": ["exact", "related"],
}}
SOURCE = 'password = "placeholder"\n'
BANDIT_REPORT = Finding("Test", "Fixture", "LOW", "MEDIUM", 1, "CWE-259", "bandit")
LLM_REPORT = Finding("Test", "Fixture", "HIGH", "HIGH", 1, "CWE-798", "llm")


def sample(case_id="one", authority="benchmark_defined", labels=()):
    return PilotInput(case_id, authority, SOURCE, labels, "CWE-259", digest(SOURCE.encode()), 8000)


class PilotRunnerTests(unittest.TestCase):
    def test_capture_then_match_reuses_original_results(self):
        case = sample(labels=(GroundTruthFinding("CWE-259", ((1, 1),)),))
        bandit = Mock(return_value=[BANDIT_REPORT])
        llm = Mock(return_value=ReviewResult(
            "success", 1.5,
            findings=(FindingWithEvidence(LLM_REPORT, 'password = "placeholder"'),),
            usage=TokenUsage(10, 20, 0), estimated_cost_nanodollars=8000,
            reported_cost_nanodollars=5000,
        ))
        events = []
        timing, modes = capture_case(case, bandit_scan=bandit, llm_review=llm, record=events.append)
        bandit.assert_called_once_with(SOURCE)
        llm.assert_called_once_with(SOURCE)
        self.assertEqual(modes["bandit"].predictions, (BANDIT_REPORT,))
        self.assertEqual(modes["llm"].predictions, (LLM_REPORT,))
        hybrid = events[-1]["result"]
        self.assertEqual(hybrid["matching"]["entries"][0]["origin"], "shared")
        self.assertEqual(hybrid["matching"]["entries"][0]["llm"]["evidence"], SOURCE.strip())
        self.assertEqual(events[2]["result"]["usage"]["output_tokens"], 20)
        self.assertEqual(events[2]["result"]["reported_cost_nanodollars"], 5000)
        self.assertAlmostEqual(timing["hybrid_reconstructed"], timing["bandit"] + timing["llm"] + hybrid["matching_overhead_seconds"])
        scores = summarize([(case, modes)], LOCK)["benchmark_defined"]["modes"]
        self.assertEqual(scores["llm"]["scores"]["exact"]["true_positives"], 0)
        self.assertEqual(scores["llm"]["scores"]["related"]["true_positives"], 1)
        self.assertEqual(scores["hybrid"]["scores"]["exact"]["true_positives"], 1)

    def test_incomplete_and_failed_do_not_become_empty_success(self):
        case = sample()
        for bandit_error, llm_outcome, hybrid_outcome in (
            (False, "incomplete", "partial"),
            (True, "success", "partial"),
            (True, "incomplete", "failed"),
            (False, "success", "complete"),
        ):
            with self.subTest(bandit_error=bandit_error, llm_outcome=llm_outcome):
                bandit = Mock(return_value=[], side_effect=RuntimeError if bandit_error else None)
                llm = Mock(return_value=ReviewResult(llm_outcome, 0.1))
                _, modes = capture_case(case, bandit_scan=bandit, llm_review=llm, record=lambda event: None)
                llm.assert_called_once_with(SOURCE)
                self.assertEqual(modes["hybrid"].outcome, hybrid_outcome)
                scores = summarize([(case, modes)], LOCK)["benchmark_defined"]["modes"]
                self.assertEqual(scores["hybrid"]["scores"]["exact"]["coverage"], int(hybrid_outcome == "complete"))

    def test_journal_refuses_repeat_after_interruption(self):
        with TemporaryDirectory() as directory:
            journal = Path(directory) / "run.jsonl"
            llm = Mock(side_effect=KeyboardInterrupt)
            bandit = Mock(return_value=[])
            with self.assertRaises(KeyboardInterrupt):
                execute(LOCK, [sample()], {}, journal=journal, bandit_scan=bandit, llm_review=llm)
            self.assertEqual(
                [json.loads(line)["event"] for line in journal.read_text().splitlines()],
                ["run_started", "bandit_result", "llm_attempt_started"],
            )
            with self.assertRaises(FileExistsError):
                execute(LOCK, [sample()], {}, journal=journal, bandit_scan=bandit, llm_review=llm)
            bandit.assert_called_once_with(SOURCE)
            llm.assert_called_once_with(SOURCE)

    def test_completed_journal_separates_strata_and_scopes_case_false_positives(self):
        with TemporaryDirectory() as directory:
            journal = Path(directory) / "run.jsonl"
            outside = Finding("Other", "Fixture", "LOW", "LOW", 1, "CWE-999", "bandit")
            bandit = Mock(side_effect=[[BANDIT_REPORT, outside], []])
            llm = Mock(return_value=ReviewResult("success", 0.0))
            cases = [sample(), sample("two", "independently_verified_real_world")]
            execute(LOCK, cases, {}, journal=journal, bandit_scan=bandit, llm_review=llm)
            self.assertEqual(bandit.call_count, 2)
            self.assertEqual(llm.call_count, 2)
            result = json.loads(journal.read_text().splitlines()[-1])
            self.assertEqual(result["event"], "run_completed")
            self.assertEqual(set(result["per_case_latency_seconds"]), {"one", "two"})
            for authority, expected in (("benchmark_defined", 1), ("independently_verified_real_world", 0)):
                bandit_result = result["metrics_by_authority"][authority]["modes"]["bandit"]
                self.assertEqual(bandit_result["scores"]["exact"]["case_false_positive_rate"], expected)
                self.assertEqual(len(bandit_result["excluded_predictions"]), expected)

    def test_changed_input_is_rejected(self):
        with self.assertRaises(ValueError):
            checked_bytes(b"modified", digest(b"original"))
