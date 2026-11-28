import asyncio
import unittest
from contextlib import suppress
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import Mock

import httpx
from fastapi.testclient import TestClient

from backend.app.analyzers.llm_budget import LLMBudget
from backend.app.analyzers.llm_reviewer import MODEL, FindingWithEvidence, ReviewResult, review_python_source
from backend.app.analyzers.models import Finding
from backend.app.main import LOCAL_FRONTEND_ORIGINS, MAX_REQUEST_BYTES, create_app
from backend.app.scan_service import ScanService


class TestAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.source = 'password = "sentra-demo-placeholder"'
        self.bandit = Mock(return_value=[
            Finding("Password", "Bandit report", "LOW", "MEDIUM", 1, "CWE-259", "bandit")
        ])
        self.llm = Mock(return_value=ReviewResult(
            "success",
            latency_seconds=0.1,
            findings=(FindingWithEvidence(
                Finding("Credential", "LLM report", "HIGH", "HIGH", 1, "CWE-798", "llm"), self.source
            ),),
            returned_model=MODEL,
        ))
        app = create_app(ScanService(bandit_scan=self.bandit, llm_review=self.llm))
        self.client = self.enterContext(TestClient(app, base_url="http://localhost:8000"))

    def post(self, mode="bandit", source=None, **kwargs):
        return self.client.post(
            "/api/scan", json={"mode": mode, "source": self.source if source is None else source}, **kwargs
        )

    def test_health_and_swagger_do_not_scan(self) -> None:
        self.assertEqual(self.client.get("/health").json(), {"status": "ok"})
        self.assertEqual(self.client.get("/docs").status_code, 200)
        paths = self.client.get("/openapi.json").json()["paths"]
        self.assertIn("get", paths["/health"])
        scan = paths["/api/scan"]["post"]
        self.assertIn("application/json", scan["requestBody"]["content"])
        self.assertIn("Idempotency-Key", [parameter["name"] for parameter in scan["parameters"]])
        self.bandit.assert_not_called()
        self.llm.assert_not_called()

    def test_all_modes_return_expected_findings(self) -> None:
        for mode, origin in (("bandit", "bandit_only"), ("llm", "llm_only"), ("hybrid", "shared")):
            with self.subTest(mode=mode):
                response = self.post(mode, headers={"Idempotency-Key": f"test-{mode}"})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["cache-control"], "no-store")
                result = response.json()
                self.assertEqual(result["outcome"], "complete")
                self.assertEqual(result["findings"][0]["origin"], origin)
                if mode == "hybrid":
                    self.assertTrue(result["findings"][0]["severity_disagreement"])
                    self.assertEqual(result["findings"][0]["match_reason"], "related_cwe")
                    self.assertEqual(result["engines"]["llm"]["findings"][0]["evidence"], self.source)
        self.assertEqual(self.bandit.call_count, 2)
        self.assertEqual(self.llm.call_count, 2)

    def test_partial_result_preserves_successful_engine(self) -> None:
        self.llm.return_value = ReviewResult("budget_exhausted", latency_seconds=0.01)
        response = self.post("hybrid", headers={"Idempotency-Key": "partial"})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["outcome"], "partial")
        self.assertEqual(body["engines"]["llm"]["outcome"], "budget_exhausted")
        self.assertIsNone(body["engines"]["llm"]["findings"])
        self.assertEqual(body["findings"], [{"origin": "bandit_only", "bandit_index": 0}])

    def test_allowlisted_cors_preflights_and_responses(self) -> None:
        for origin in LOCAL_FRONTEND_ORIGINS:
            with self.subTest(origin=origin):
                preflight = self.client.options("/api/scan", headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "Content-Type, Idempotency-Key",
                })
                self.assertEqual(preflight.status_code, 200)
                self.assertEqual(preflight.headers["access-control-allow-origin"], origin)
                response = self.post(headers={"Origin": origin})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["access-control-allow-origin"], origin)
        same_origin = self.post(headers={"Origin": "http://localhost:8000"})
        self.assertEqual(same_origin.status_code, 200)
        self.assertNotIn("access-control-allow-origin", same_origin.headers)

    def test_disallowed_browser_origins_and_hosts_never_scan(self) -> None:
        for origin in ("https://unapproved.example", "http://localhost:9000", "null"):
            with self.subTest(origin=origin):
                response = self.post(headers={"Origin": origin})
                self.assertEqual(response.status_code, 403)
                self.assertEqual(response.json(), {"error": "origin_not_allowed"})
                self.assertNotIn("access-control-allow-origin", response.headers)
        preflight = self.client.options("/api/scan", headers={
            "Origin": "https://unapproved.example", "Access-Control-Request-Method": "POST"
        })
        self.assertEqual(preflight.status_code, 403)
        self.assertEqual(self.post(headers={"Host": "unapproved.example"}).status_code, 400)
        self.bandit.assert_not_called()

    def test_content_type_must_be_json(self) -> None:
        for content_type in (None, "text/plain", "application/x-www-form-urlencoded"):
            with self.subTest(content_type=content_type):
                headers = {"Origin": LOCAL_FRONTEND_ORIGINS[0]}
                if content_type:
                    headers["Content-Type"] = content_type
                response = self.client.post("/api/scan", content=b'{"mode":"bandit","source":"x=1"}',
                                            headers=headers)
                self.assertEqual(response.status_code, 415)
                self.assertEqual(response.json(), {"error": "json_required"})
                self.assertEqual(response.headers["access-control-allow-origin"], LOCAL_FRONTEND_ORIGINS[0])
        self.bandit.assert_not_called()
        self.assertEqual(self.post(headers={"Content-Type": "application/json; charset=utf-8"}).status_code, 200)

    def test_validation_errors_do_not_echo_raw_body_or_fields(self) -> None:
        marker = "PRIVATE-REQUEST-MARKER"
        invalid = self.client.post("/api/scan", json={
            "mode": marker, "source": {"private": marker}, marker: "unknown field"
        })
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(invalid.json()["error"], "invalid_request")
        self.assertNotIn(marker, invalid.text)
        malformed = self.client.post(
            "/api/scan", content=f'{{"source":"{marker}"', headers={"Content-Type": "application/json"}
        )
        self.assertEqual(malformed.status_code, 422)
        self.assertNotIn(marker, malformed.text)
        self.bandit.assert_not_called()
        self.llm.assert_not_called()

    def test_decoded_source_limit_measures_utf8_bytes(self) -> None:
        self.assertEqual(self.post(source="é" * 8_192).status_code, 200)
        response = self.post(source="é" * 8_193)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.json()["error"], "source_too_large")
        self.bandit.assert_called_once()

    def test_paid_modes_validate_keys_and_cache_identical_retries(self) -> None:
        self.assertEqual(self.post("llm").status_code, 422)
        self.assertEqual(self.post("hybrid", headers={"Idempotency-Key": "contains space"}).status_code, 422)
        duplicate_headers = [("Idempotency-Key", "first"), ("Idempotency-Key", "second")]
        self.assertEqual(self.post("llm", headers=duplicate_headers).status_code, 422)
        self.llm.assert_not_called()
        headers = {"Idempotency-Key": "one"}
        initial = self.post("llm", headers=headers)
        self.assertEqual(initial.status_code, 200)
        self.assertEqual(self.post("llm", headers=headers).json(), initial.json())
        conflict = self.post("llm", source="other = 42", headers=headers)
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(conflict.json(), {"error": "idempotency_conflict"})
        self.llm.assert_called_once()

    def test_unexpected_error_is_sanitized_and_cached_by_key(self) -> None:
        self.llm.side_effect = RuntimeError("PRIVATE-ENGINE-DETAIL")
        for _ in range(2):
            response = self.post("llm", headers={"Idempotency-Key": "failed"})
            self.assertEqual(response.status_code, 500)
            self.assertEqual(response.json(), {"error": "scan_execution_failed"})
        self.llm.assert_called_once()

    def test_real_budget_guard_rejects_before_mocked_api_call(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        budget = LLMBudget(Path(directory) / "budget.sqlite3", limit_nanodollars=0)
        api_client = Mock()
        app = create_app(ScanService(llm_review=lambda source: review_python_source(
            source, client=api_client, budget=budget
        )))
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            response = client.post(
                "/api/scan", json={"mode": "llm", "source": self.source},
                headers={"Idempotency-Key": "budget-test"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["outcome"], "failed")
        self.assertEqual(response.json()["engines"]["llm"]["outcome"], "budget_exhausted")
        api_client.with_options.return_value.responses.create.assert_not_called()


class TestStreamingAndCancellation(unittest.IsolatedAsyncioTestCase):
    async def test_stream_limit_without_content_length_stops_reading_before_json_validation(self) -> None:
        scanner = Mock(return_value=[])
        app = create_app(ScanService(bandit_scan=scanner))
        consumed = []

        async def body():
            for chunk in (b"!" * MAX_REQUEST_BYTES, b"x", b"unused"):
                consumed.append(len(chunk))
                yield chunk

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://127.0.0.1:8000") as client:
            response = await client.post("/api/scan", content=body(),
                                         headers={"Content-Type": "application/json"})
            self.assertEqual(response.status_code, 413)
            self.assertEqual(consumed, [MAX_REQUEST_BYTES, 1])
            exact = await client.post(
                "/api/scan", content=b'{"mode":"bandit","source":"x=1"}'.ljust(MAX_REQUEST_BYTES),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(exact.status_code, 200)
        scanner.assert_called_once_with("x=1")

    async def test_cancellation_keeps_active_slot_and_key_until_worker_completes(self) -> None:
        started, release = Event(), Event()

        def run_review(_source):
            started.set()
            if not release.wait(5):
                raise AssertionError("The test never released the worker.")
            return ReviewResult("success", latency_seconds=0.1)

        reviewer = Mock(side_effect=run_review)
        app = create_app(ScanService(llm_review=reviewer))
        payload = {"mode": "llm", "source": "answer = 42"}
        headers = {"Idempotency-Key": "held"}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://127.0.0.1:8000") as client:
            original = asyncio.create_task(client.post("/api/scan", json=payload, headers=headers))
            try:
                self.assertTrue(await asyncio.to_thread(started.wait, 5))
                original.cancel()
                self.assertEqual((await client.get("/health")).status_code, 200)
                pending = await client.post("/api/scan", json=payload, headers=headers)
                self.assertEqual(pending.status_code, 409)
                self.assertEqual(pending.json(), {"error": "scan_in_progress"})
                busy = await client.post("/api/scan", json=payload, headers={"Idempotency-Key": "other"})
                self.assertEqual(busy.status_code, 429)
                self.assertEqual(busy.json(), {"error": "scan_capacity_exhausted"})
            finally:
                release.set()
                with suppress(asyncio.CancelledError):
                    await original

            async def wait_for_replay():
                while True:
                    retry = await client.post("/api/scan", json=payload, headers=headers)
                    if retry.status_code != 409:
                        return retry
                    await asyncio.sleep(0.01)

            replay = await asyncio.wait_for(wait_for_replay(), 5)
            self.assertEqual(replay.status_code, 200)
            self.assertEqual(replay.json()["outcome"], "complete")
            reviewer.assert_called_once_with("answer = 42")
