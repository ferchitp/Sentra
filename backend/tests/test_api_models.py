import json
import unittest

from pydantic import ValidationError

from backend.app.analyzers.llm_reviewer import MODEL, TokenUsage
from backend.app.analyzers.models import Finding
from backend.app.api_models import (
    MAX_SOURCE_BYTES,
    FindingResponse,
    ScanRequest,
    ScanResponse,
    TokenUsageResponse,
    public_scan_validation_errors,
)


class TestScanRequest(unittest.TestCase):
    def test_valid_modes_preserve_source_exactly(self) -> None:
        source = "\nif True:\r\n    answer = 42  \r\n"
        for mode in ("bandit", "llm", "hybrid"):
            with self.subTest(mode=mode):
                request = ScanRequest.model_validate({"mode": mode, "source": source})
                self.assertEqual(request.mode, mode)
                self.assertEqual(request.source, source)

    def test_invalid_modes(self) -> None:
        for mode in ("static", "Bandit", ""):
            with self.subTest(mode=mode), self.assertRaises(ValidationError):
                ScanRequest.model_validate({"mode": mode, "source": "x = 1"})

    def test_missing_fields(self) -> None:
        for payload in ({"mode": "bandit"}, {"source": "x = 1"}):
            with self.subTest(fields=tuple(payload)), self.assertRaises(ValidationError):
                ScanRequest.model_validate(payload)

    def test_incorrect_field_types(self) -> None:
        for field, value in (
            ("mode", 1),
            ("mode", None),
            ("source", 1),
            ("source", True),
            ("source", None),
            ("source", ["x = 1"]),
            ("source", b"x = 1"),
        ):
            with self.subTest(field=field, value_type=type(value)), self.assertRaises(ValidationError):
                ScanRequest.model_validate({"mode": "bandit", "source": "x = 1", field: value})

    def test_ascii_size_boundary(self) -> None:
        self.assertEqual(MAX_SOURCE_BYTES, 16_384)
        source = "#" + "a" * 16_383
        request = ScanRequest.model_validate({"mode": "bandit", "source": source})
        self.assertEqual(len(request.source), 16_384)
        with self.assertRaises(ValidationError) as caught:
            ScanRequest.model_validate({"mode": "bandit", "source": source + "a"})
        self.assertEqual(caught.exception.errors(include_input=False)[0]["type"], "source_too_large")

    def test_multibyte_utf8_size_boundary(self) -> None:
        source = "#" + "é" * 8_191 + "!"
        request = ScanRequest.model_validate({"mode": "llm", "source": source})
        self.assertEqual(len(request.source.encode("utf-8")), 16_384)
        with self.assertRaises(ValidationError):
            ScanRequest.model_validate({"mode": "llm", "source": source + "é"})

    def test_invalid_unicode(self) -> None:
        with self.assertRaises(ValidationError):
            ScanRequest.model_validate({"mode": "hybrid", "source": "# \ud800"})

    def test_blank_source_is_rejected(self) -> None:
        for source in ("", " \t\r\n"):
            with self.subTest(length=len(source)), self.assertRaises(ValidationError):
                ScanRequest.model_validate({"mode": "llm", "source": source})

    def test_public_errors_omit_submitted_values_and_unknown_field_names(self) -> None:
        marker = "PRIVATE-SUBMISSION-MARKER"
        with self.assertRaises(ValidationError) as caught:
            ScanRequest.model_validate(
                {"mode": "hybrid", "source": {"code": marker}, marker: True}
            )
        details = public_scan_validation_errors(caught.exception.errors())
        self.assertEqual(
            details,
            [
                {"field": "source", "code": "string_type"},
                {"field": None, "code": "extra_forbidden"},
            ],
        )
        self.assertNotIn(marker, json.dumps({"errors": details}))

    def test_public_size_error_omits_source(self) -> None:
        marker = "PRIVATE-SUBMISSION-MARKER"
        with self.assertRaises(ValidationError) as caught:
            ScanRequest.model_validate({"mode": "bandit", "source": marker * 1_000})
        details = public_scan_validation_errors(caught.exception.errors())
        self.assertEqual(details, [{"field": "source", "code": "source_too_large"}])
        self.assertNotIn(marker, json.dumps({"errors": details}))


class TestScanResponse(unittest.TestCase):
    def setUp(self) -> None:
        bandit = Finding("Bandit rule", "Bandit description", "LOW", "MEDIUM", 1, "CWE-259", "bandit")
        llm = Finding("LLM finding", "LLM description", "HIGH", "HIGH", 1, "CWE-798", "llm")
        self.payload = {
            "mode": "hybrid",
            "outcome": "complete",
            "engines": {
                "bandit": {
                    "outcome": "success",
                    "latency_seconds": 0.2,
                    "findings": [FindingResponse.model_validate(bandit)],
                },
                "llm": {
                    "outcome": "success",
                    "latency_seconds": 2.6,
                    "findings": [
                        FindingResponse.model_validate(llm).model_dump()
                        | {"evidence": 'password = "demo-placeholder"'}
                    ],
                },
            },
            "findings": [
                {
                    "origin": "shared",
                    "bandit_index": 0,
                    "llm_index": 0,
                    "match_reason": "related_cwe",
                    "severity_disagreement": True,
                }
            ],
            "metadata": {
                "latency_seconds": 2.8,
                "requested_model": MODEL,
                "returned_model": MODEL,
                "prompt_version": "1.0.0",
                "matching_rule_version": "1.0.0",
                "cwe_relationship_version": "1.0.0",
                "usage": TokenUsageResponse.model_validate(TokenUsage(296, 103, 0)),
                "estimated_cost_nanodollars": 6_224_250,
                "reported_cost_nanodollars": 685_500,
            },
        }

    def test_shared_result_round_trips_with_original_ratings_evidence_and_metadata(self) -> None:
        response = ScanResponse.model_validate(self.payload)
        serialized = response.model_dump_json()
        self.assertEqual(ScanResponse.model_validate_json(serialized), response)
        body = json.loads(serialized)
        entry = body["findings"][0]
        bandit = body["engines"]["bandit"]["findings"][entry["bandit_index"]]
        llm = body["engines"]["llm"]["findings"][entry["llm_index"]]
        self.assertEqual((bandit["cwe_id"], bandit["severity"], bandit["confidence"]),
                         ("CWE-259", "LOW", "MEDIUM"))
        self.assertEqual((llm["cwe_id"], llm["severity"], llm["confidence"]),
                         ("CWE-798", "HIGH", "HIGH"))
        self.assertEqual(llm["evidence"], 'password = "demo-placeholder"')
        self.assertTrue(entry["severity_disagreement"])
        self.assertEqual(entry["match_reason"], "related_cwe")
        self.assertEqual(body["metadata"]["usage"]["input_tokens"], 296)
        self.assertEqual(body["metadata"]["reported_cost_nanodollars"], 685_500)

    def test_partial_result_preserves_original_and_failed_engine_is_null(self) -> None:
        self.payload["outcome"] = "partial"
        self.payload["engines"]["llm"] = {
            "outcome": "budget_exhausted", "latency_seconds": 0.01, "findings": None
        }
        self.payload["findings"] = [{"origin": "bandit_only", "bandit_index": 0}]
        body = ScanResponse.model_validate(self.payload).model_dump(mode="json")
        self.assertEqual(body["outcome"], "partial")
        self.assertEqual(body["engines"]["llm"]["outcome"], "budget_exhausted")
        self.assertIsNone(body["engines"]["llm"]["findings"])
        self.assertEqual(body["findings"][0]["origin"], "bandit_only")

    def test_successful_empty_result_differs_from_failed_result(self) -> None:
        self.payload["mode"] = "bandit"
        self.payload["findings"] = []
        for engine_outcome, scan_outcome, findings in (
            ("success", "complete", []),
            ("timeout", "failed", None),
        ):
            with self.subTest(scan_outcome=scan_outcome):
                self.payload["outcome"] = scan_outcome
                self.payload["engines"] = {
                    "bandit": {
                        "outcome": engine_outcome, "latency_seconds": 0.1, "findings": findings
                    }
                }
                body = ScanResponse.model_validate(self.payload).model_dump(mode="json")
                self.assertEqual(body["engines"]["bandit"]["findings"], findings)
                self.assertIsNone(body["engines"]["llm"])

    def test_llm_only_result_keeps_evidence(self) -> None:
        self.payload["mode"] = "llm"
        del self.payload["engines"]["bandit"]
        self.payload["findings"] = [{"origin": "llm_only", "llm_index": 0}]
        body = ScanResponse.model_validate(self.payload).model_dump(mode="json")
        self.assertEqual(body["findings"], [{"origin": "llm_only", "llm_index": 0}])
        self.assertIsNotNone(body["engines"]["llm"]["findings"][0]["evidence"])

    def test_rejects_inconsistent_engine_results_and_scan_outcome(self) -> None:
        for outcome, findings in (("success", None), ("timeout", []), ("timeout", None)):
            with self.subTest(outcome=outcome, findings=findings):
                self.payload["engines"]["llm"].update(outcome=outcome, findings=findings)
                with self.assertRaises(ValidationError):
                    ScanResponse.model_validate(self.payload)

    def test_rejects_unknown_duplicate_or_missing_finding_references(self) -> None:
        original = self.payload["findings"][0]
        cases = [
            [{**original, "bandit_index": 1}],
            [original, {"origin": "llm_only", "llm_index": 0}],
            [{"origin": "bandit_only", "bandit_index": 0}],
            [{**original, "severity_disagreement": False}],
            [{**original, "match_reason": "same_line_only"}],
        ]
        for entries in cases:
            with self.subTest(entries=entries):
                self.payload["findings"] = entries
                with self.assertRaises(ValidationError):
                    ScanResponse.model_validate(self.payload)

    def test_rejects_invalid_research_metadata(self) -> None:
        for field, value in (
            ("reported_cost_nanodollars", 1.25),
            ("estimated_cost_nanodollars", -1),
            ("latency_seconds", float("inf")),
            ("usage", {"input_tokens": 1, "output_tokens": 0, "cached_input_tokens": 2}),
        ):
            with self.subTest(field=field):
                payload = {**self.payload, "metadata": {**self.payload["metadata"], field: value}}
                with self.assertRaises(ValidationError):
                    ScanResponse.model_validate(payload)

    def test_rejects_invalid_finding_fields(self) -> None:
        original = self.payload["engines"]["llm"]["findings"][0]
        for field, value in (
            ("severity", "CRITICAL"),
            ("confidence", "high"),
            ("line_number", True),
            ("cwe_id", "CWE-0259"),
            ("evidence", " "),
            ("analysis_source", "bandit"),
        ):
            with self.subTest(field=field):
                self.payload["engines"]["llm"]["findings"] = [{**original, field: value}]
                with self.assertRaises(ValidationError):
                    ScanResponse.model_validate(self.payload)
