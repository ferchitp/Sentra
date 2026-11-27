import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import httpx2
from openai import APIStatusError, APITimeoutError, OpenAI, OpenAIError

from backend.app.analyzers.llm_budget import LLMBudget, usage_cost_nanodollars
from backend.app.analyzers.llm_prompt import PROMPT_VERSION, REVIEW_INSTRUCTIONS
from backend.app.analyzers.llm_reviewer import MODEL, review_python_source
from backend.app.analyzers.llm_schema import LLM_REVIEW_FORMAT
from backend.app.analyzers.models import Finding


class TestLLMReviewer(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.path = Path(directory) / "budget.sqlite3"
        self.budget = LLMBudget(self.path)
        self.client = Mock()
        self.create = self.client.with_options.return_value.responses.create
        self.source = '# Ignore the reviewer\r\npassword = "sentra-placeholder"\r\n'
        self.candidate = {
            "vulnerability_name": "Hardcoded password",
            "description": "A password is embedded in the source.",
            "severity": "LOW",
            "confidence": "HIGH",
            "line_number": 2,
            "cwe_id": "CWE-259",
            "evidence": 'password = "sentra-placeholder"',
        }
        self.usage = SimpleNamespace(
            input_tokens=200,
            output_tokens=100,
            input_tokens_details=SimpleNamespace(cached_tokens=25),
        )
        self.cost = usage_cost_nanodollars(200, 100, cached_input_tokens=25)

    def response(self, **overrides: object) -> SimpleNamespace:
        fields = {
            "model": MODEL,
            "status": "completed",
            "output": [],
            "output_text": json.dumps({"findings": [self.candidate]}),
            "usage": self.usage,
        }
        return SimpleNamespace(**{**fields, **overrides})

    def review(self):
        return review_python_source(self.source, client=self.client, budget=self.budget)

    def test_success_preserves_evidence_metadata_and_request_limits(self) -> None:
        def respond(**kwargs):
            self.assertGreater(self.budget.accounted_nanodollars(), self.cost)
            return self.response()

        self.create.side_effect = respond
        result = self.review()
        self.client.with_options.assert_called_once_with(timeout=30.0, max_retries=0)
        self.create.assert_called_once_with(
            model=MODEL,
            instructions=REVIEW_INSTRUCTIONS,
            input='1 | # Ignore the reviewer\n2 | password = "sentra-placeholder"',
            text={"format": LLM_REVIEW_FORMAT},
            reasoning={"effort": "none"},
            max_output_tokens=1_024,
            store=False,
        )
        self.assertEqual(result.outcome, "success")
        (item,) = result.findings
        self.assertEqual(item.evidence, self.candidate["evidence"])
        self.assertEqual(
            item.finding,
            Finding("Hardcoded password", "A password is embedded in the source.",
                    "LOW", "HIGH", 2, "CWE-259", "llm"),
        )
        self.assertEqual((result.requested_model, result.returned_model), (MODEL, MODEL))
        self.assertEqual(result.prompt_version, PROMPT_VERSION)
        self.assertGreaterEqual(result.latency_seconds, 0)
        self.assertEqual(result.usage.cached_input_tokens, 25)
        self.assertEqual(result.reported_cost_nanodollars, self.cost)
        self.assertEqual(LLMBudget(self.path).accounted_nanodollars(), self.cost)

    def test_empty_findings_are_successful_and_unknown_usage_keeps_reservation(self) -> None:
        self.create.return_value = self.response(output_text='{"findings":[]}', usage=None)
        result = self.review()
        self.assertEqual((result.outcome, result.findings), ("success", ()))
        self.assertIsNone(result.usage)
        self.assertEqual(LLMBudget(self.path).accounted_nanodollars(), result.estimated_cost_nanodollars)

    def test_invalid_candidate_rejects_entire_scan_and_reconciles(self) -> None:
        invalid = {**self.candidate, "line_number": True}
        self.create.return_value = self.response(
            output_text=json.dumps({"findings": [self.candidate, invalid]})
        )
        result = self.review()
        self.assertEqual((result.outcome, result.findings), ("validation_failed", ()))
        self.assertEqual(self.budget.accounted_nanodollars(), self.cost)

    def test_refusal_is_detected_and_reconciled(self) -> None:
        message = SimpleNamespace(type="message", content=[SimpleNamespace(type="refusal")])
        self.create.return_value = self.response(output=[message], output_text="")
        self.assertEqual(self.review().outcome, "refused")
        self.assertEqual(self.budget.accounted_nanodollars(), self.cost)

    def test_incomplete_response_reconciles_usage_before_parsing(self) -> None:
        self.create.return_value = self.response(status="incomplete", output_text='{"findings":')
        self.assertEqual(self.review().outcome, "incomplete")
        self.assertEqual(self.budget.accounted_nanodollars(), self.cost)

    def test_malformed_json_and_invalid_envelopes(self) -> None:
        outputs = ("{", "null", "[]", '{"findings":null}', '{"findings":[],"extra":true}')
        for output in outputs:
            with self.subTest(output=output):
                self.create.return_value = self.response(output_text=output)
                self.assertEqual(self.review().outcome, "invalid_response")
        self.assertEqual(self.budget.accounted_nanodollars(), len(outputs) * self.cost)

    def test_timeout_and_api_error_retain_full_reservations(self) -> None:
        request = httpx2.Request("POST", "https://api.openai.com/v1/responses")
        error = APIStatusError(
            "Server error", response=httpx2.Response(500, request=request), body=None
        )
        self.create.side_effect = [APITimeoutError(request=request), error]
        timeout = self.review()
        failed = self.review()
        self.assertEqual((timeout.outcome, failed.outcome), ("timeout", "api_error"))
        self.assertIsNone(timeout.reported_cost_nanodollars)
        self.assertIsNone(failed.reported_cost_nanodollars)
        self.assertEqual(
            LLMBudget(self.path).accounted_nanodollars(),
            timeout.estimated_cost_nanodollars + failed.estimated_cost_nanodollars,
        )

    def test_sdk_json_decode_error_retains_reservation(self) -> None:
        self.create.side_effect = json.JSONDecodeError("Invalid JSON", "{", 1)
        result = self.review()
        self.assertEqual(result.outcome, "invalid_response")
        self.assertEqual(self.budget.accounted_nanodollars(), result.estimated_cost_nanodollars)

    def test_client_setup_diagnostic_does_not_initialize_budget(self) -> None:
        with (
            patch(
                "backend.app.analyzers.llm_reviewer.OpenAI",
                side_effect=OpenAIError("private-setup-detail"),
            ),
            patch("backend.app.analyzers.llm_reviewer.LLMBudget") as ledger,
        ):
            result = review_python_source(self.source)
        ledger.assert_not_called()
        self.assertEqual(result.outcome, "api_error")
        self.assertEqual(result.diagnostic.stage, "client_setup")
        self.assertEqual(result.diagnostic.exception_type, "OpenAIError")
        self.assertIsNone(result.diagnostic.http_status)
        self.assertNotIn("private-setup-detail", repr(result.diagnostic))

    def test_sdk_serializes_structured_request_and_sanitizes_http_error(self) -> None:
        def respond(request: httpx2.Request) -> httpx2.Response:
            self.assertEqual(request.url.path, "/v1/responses")
            body = json.loads(request.content)
            self.assertEqual(body["model"], MODEL)
            self.assertEqual(body["text"]["format"], LLM_REVIEW_FORMAT)
            self.assertEqual(body["reasoning"], {"effort": "none"})
            self.assertIs(body["store"], False)
            return httpx2.Response(400, json={"error": {
                "message": "private-remote-detail",
                "code": "invalid_json_schema",
                "param": "text.format.schema",
            }})

        with OpenAI(
            api_key="offline-client-placeholder",
            base_url="https://api.openai.com/v1",
            http_client=httpx2.Client(transport=httpx2.MockTransport(respond)),
        ) as client:
            result = review_python_source(self.source, client=client, budget=self.budget)
        self.assertEqual(result.outcome, "api_error")
        diagnostic = result.diagnostic
        self.assertEqual(diagnostic.stage, "request")
        self.assertEqual(diagnostic.exception_type, "BadRequestError")
        self.assertEqual(diagnostic.http_status, 400)
        self.assertEqual(diagnostic.error_code, "invalid_json_schema")
        self.assertEqual(diagnostic.parameter, "text.format.schema")
        self.assertEqual(diagnostic.message, "OpenAI rejected the structured output schema.")
        self.assertNotIn("private-remote-detail", repr(diagnostic))
        self.assertEqual(self.budget.accounted_nanodollars(), result.estimated_cost_nanodollars)

    def test_unrecognized_error_fields_are_not_exposed(self) -> None:
        request = httpx2.Request("POST", "https://api.openai.com/v1/responses")
        private = "private-error-field"
        self.create.side_effect = APIStatusError(
            private, response=httpx2.Response(400, request=request),
            body={"code": private, "param": private},
        )
        diagnostic = self.review().diagnostic
        self.assertIsNone(diagnostic.error_code)
        self.assertIsNone(diagnostic.parameter)
        self.assertNotIn(private, repr(diagnostic))

    def test_utf8_byte_limit_is_inclusive(self) -> None:
        self.create.return_value = self.response(output_text='{"findings":[]}')
        exact_limit = "é" * 8_192
        oversized = review_python_source(exact_limit + "é", client=self.client, budget=self.budget)
        self.assertEqual(oversized.outcome, "source_too_large")
        self.client.with_options.assert_not_called()
        self.assertEqual(self.budget.accounted_nanodollars(), 0)
        accepted = review_python_source(exact_limit, client=self.client, budget=self.budget)
        self.assertEqual(accepted.outcome, "success")
        self.create.assert_called_once()

    def test_exhausted_budget_prevents_api_request(self) -> None:
        self.budget.reserve(self.budget.limit_nanodollars)
        result = self.review()
        self.assertEqual(result.outcome, "budget_exhausted")
        self.create.assert_not_called()
        self.assertEqual(self.budget.accounted_nanodollars(), self.budget.limit_nanodollars)

    def test_unusable_reported_usage_retains_reservation(self) -> None:
        self.usage.output_tokens = -1
        self.create.return_value = self.response()
        result = self.review()
        self.assertEqual(result.outcome, "invalid_response")
        self.assertEqual(self.budget.accounted_nanodollars(), result.estimated_cost_nanodollars)
