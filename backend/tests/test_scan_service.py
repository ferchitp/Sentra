import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event
from unittest.mock import Mock

from backend.app.analyzers.bandit_runner import BanditTimeoutError
from backend.app.analyzers.llm_reviewer import MODEL, FindingWithEvidence, ReviewResult, TokenUsage
from backend.app.analyzers.models import Finding
from backend.app.api_models import ScanRequest
from backend.app.scan_service import ScanService, ScanServiceError


class TestScanService(unittest.TestCase):
    def setUp(self) -> None:
        self.source = 'password = "sentra-demo-placeholder"'
        self.bandit_finding = Finding(
            "Bandit report", "Bandit description", "LOW", "MEDIUM", 1, "CWE-259", "bandit"
        )
        self.llm_finding = FindingWithEvidence(
            Finding("LLM report", "LLM description", "HIGH", "HIGH", 1, "CWE-798", "llm"),
            self.source,
        )
        self.review = ReviewResult(
            "success",
            latency_seconds=2.645,
            findings=(self.llm_finding,),
            returned_model=MODEL,
            usage=TokenUsage(296, 103, 0),
            estimated_cost_nanodollars=6_224_250,
            reported_cost_nanodollars=685_500,
        )
        self.bandit = Mock(return_value=[self.bandit_finding])
        self.llm = Mock(return_value=self.review)
        self.service = ScanService(bandit_scan=self.bandit, llm_review=self.llm)

    def request(self, mode, source=None):
        return ScanRequest(mode=mode, source=self.source if source is None else source)

    def assert_service_error(self, expected, request, key=None, *, service=None) -> None:
        with self.assertRaises(ScanServiceError) as caught:
            (service or self.service).scan(request, idempotency_key=key)
        self.assertEqual(caught.exception.code, expected)
        self.assertEqual(str(caught.exception), expected)

    def test_bandit_mode_dispatches_only_to_bandit(self) -> None:
        response = self.service.scan(self.request("bandit"))
        self.bandit.assert_called_once_with(self.source)
        self.llm.assert_not_called()
        self.assertEqual(response.outcome, "complete")
        self.assertEqual(response.findings[0].origin, "bandit_only")
        self.assertEqual(response.engines.bandit.findings[0].cwe_id, "CWE-259")
        self.assertIsNone(response.engines.llm)

    def test_llm_mode_dispatches_only_to_llm_and_preserves_metadata(self) -> None:
        response = self.service.scan(self.request("llm"), idempotency_key="llm-1")
        self.bandit.assert_not_called()
        self.llm.assert_called_once_with(self.source)
        self.assertEqual(response.outcome, "complete")
        self.assertEqual(response.findings[0].origin, "llm_only")
        self.assertEqual(response.engines.llm.findings[0].evidence, self.source)
        self.assertEqual(response.engines.llm.latency_seconds, 2.645)
        self.assertEqual(response.metadata.requested_model, MODEL)
        self.assertEqual(response.metadata.returned_model, MODEL)
        self.assertEqual(response.metadata.prompt_version, self.review.prompt_version)
        self.assertEqual(response.metadata.usage.input_tokens, 296)
        self.assertEqual(response.metadata.estimated_cost_nanodollars, 6_224_250)
        self.assertEqual(response.metadata.reported_cost_nanodollars, 685_500)

    def test_hybrid_reuses_orchestrator_and_preserves_disagreement(self) -> None:
        response = self.service.scan(self.request("hybrid"), idempotency_key="hybrid-1")
        self.bandit.assert_called_once_with(self.source)
        self.llm.assert_called_once_with(self.source)
        self.assertEqual(response.outcome, "complete")
        (entry,) = response.findings
        self.assertEqual((entry.origin, entry.match_reason), ("shared", "related_cwe"))
        self.assertTrue(entry.severity_disagreement)
        bandit = response.engines.bandit.findings[entry.bandit_index]
        llm = response.engines.llm.findings[entry.llm_index]
        self.assertEqual((bandit.cwe_id, bandit.severity, bandit.confidence), ("CWE-259", "LOW", "MEDIUM"))
        self.assertEqual((llm.cwe_id, llm.severity, llm.confidence), ("CWE-798", "HIGH", "HIGH"))
        self.assertEqual(llm.evidence, self.source)
        self.assertEqual(response.metadata.matching_rule_version, "1.0.0")
        self.assertEqual(response.metadata.cwe_relationship_version, "1.0.0")

    def test_duplicate_original_reports_have_distinct_references(self) -> None:
        self.bandit.return_value = [self.bandit_finding, self.bandit_finding]
        response = self.service.scan(self.request("hybrid"), idempotency_key="hybrid-duplicates")
        self.assertEqual([entry.origin for entry in response.findings], ["bandit_only", "bandit_only", "llm_only"])
        self.assertEqual([entry.bandit_index for entry in response.findings[:2]], [0, 1])

    def test_partial_and_failed_scans_keep_engine_failure_outcomes(self) -> None:
        self.llm.return_value = replace(self.review, outcome="budget_exhausted", findings=())
        partial = self.service.scan(self.request("hybrid"), idempotency_key="partial")
        self.assertEqual(partial.outcome, "partial")
        self.assertEqual(partial.engines.llm.outcome, "budget_exhausted")
        self.assertIsNone(partial.engines.llm.findings)
        self.assertEqual(partial.findings[0].origin, "bandit_only")

        self.bandit.side_effect = BanditTimeoutError("Private engine detail")
        failed = self.service.scan(self.request("hybrid"), idempotency_key="failed")
        self.assertEqual(failed.outcome, "failed")
        self.assertEqual(failed.engines.bandit.outcome, "timeout")
        self.assertIsNone(failed.engines.bandit.findings)
        self.assertEqual(failed.findings, [])
        self.assertNotIn("Private engine detail", failed.model_dump_json())

    def test_successful_empty_scan_returns_list(self) -> None:
        self.bandit.return_value = []
        response = self.service.scan(self.request("bandit"))
        self.assertEqual(response.outcome, "complete")
        self.assertEqual(response.engines.bandit.findings, [])
        self.assertEqual(response.findings, [])

    def test_retries_replay_an_independent_copy_and_keys_conflict_on_input_or_mode(self) -> None:
        request = self.request("llm")
        response = self.service.scan(request, idempotency_key="same")
        response.findings.clear()
        replay = self.service.scan(request, idempotency_key="same")
        self.assertEqual(len(replay.findings), 1)
        replay.findings.clear()
        self.assertEqual(len(self.service.scan(request, idempotency_key="same").findings), 1)
        self.assert_service_error("idempotency_conflict", self.request("llm", self.source + "\n"), "same")
        self.assert_service_error("idempotency_conflict", self.request("hybrid"), "same")
        self.llm.assert_called_once_with(self.source)
        self.bandit.assert_not_called()

    def test_paid_modes_require_valid_keys(self) -> None:
        for key in (None, "", "contains space", "x" * 129):
            with self.subTest(key=key):
                self.assert_service_error("invalid_idempotency_key", self.request("llm"), key)
        self.llm.assert_not_called()

    def test_concurrent_limits_and_atomic_in_progress_detection(self) -> None:
        paid_started, local_started, release = Event(), Event(), Event()

        def held_scan(started, result):
            started.set()
            if not release.wait(5):
                raise AssertionError("The test never released the scan.")
            return result

        self.llm.side_effect = lambda source: held_scan(paid_started, self.review)
        self.bandit.side_effect = lambda source: held_scan(local_started, [self.bandit_finding])
        with ThreadPoolExecutor(max_workers=2) as pool:
            try:
                paid = pool.submit(self.service.scan, self.request("llm"), idempotency_key="held")
                self.assertTrue(paid_started.wait(5))
                self.assert_service_error("scan_in_progress", self.request("llm"), "held")
                self.assert_service_error("idempotency_conflict", self.request("hybrid"), "held")
                self.assert_service_error("scan_capacity_exhausted", self.request("llm"), "second-paid")
                local = pool.submit(self.service.scan, self.request("bandit"))
                self.assertTrue(local_started.wait(5))
                self.assert_service_error("scan_capacity_exhausted", self.request("bandit"))
                self.llm.assert_called_once()
                self.bandit.assert_called_once()
            finally:
                release.set()
            self.assertEqual(paid.result(timeout=5).outcome, "complete")
            self.assertEqual(local.result(timeout=5).outcome, "complete")
        self.assertEqual(self.service.scan(self.request("llm"), idempotency_key="second-paid").outcome, "complete")

    def test_cache_retains_active_keys_and_applies_ttl_after_completion(self) -> None:
        now = [0.0]
        started, release = Event(), Event()

        def held_review(source):
            started.set()
            if not release.wait(5):
                raise AssertionError("The test never released the scan.")
            return self.review

        self.llm.side_effect = held_review
        service = ScanService(llm_review=self.llm, cache_ttl_seconds=10, cache_capacity=1, clock=lambda: now[0])
        request = self.request("llm")
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(service.scan, request, idempotency_key="active")
            try:
                self.assertTrue(started.wait(5))
                now[0] = 100
                self.assert_service_error("scan_in_progress", request, "active", service=service)
            finally:
                release.set()
            self.assertEqual(running.result(timeout=5).outcome, "complete")

        self.assert_service_error("idempotency_cache_full", request, "another", service=service)
        now[0] = 109
        self.assertEqual(service.scan(request, idempotency_key="active").outcome, "complete")
        self.llm.assert_called_once()
        now[0] = 110
        self.assertEqual(service.scan(request, idempotency_key="another").outcome, "complete")
        self.assertEqual(self.llm.call_count, 2)

    def test_unexpected_failure_releases_slots_without_repeating_billable_work(self) -> None:
        self.llm.side_effect = [RuntimeError("Private exception details"), self.review]
        request = self.request("llm")
        self.assert_service_error("scan_execution_failed", request, "fault")
        self.assert_service_error("scan_execution_failed", request, "fault")
        self.llm.assert_called_once()
        response = self.service.scan(request, idempotency_key="different")
        self.assertEqual(response.outcome, "complete")
        self.assertEqual(self.llm.call_count, 2)
