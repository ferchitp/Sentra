import unittest

from backend.app.analyzers.llm_schema import (
    LLMFindingCandidate,
    validate_and_convert_finding,
)
from backend.app.analyzers.models import Finding


class TestValidateAndConvertFinding(unittest.TestCase):
    def setUp(self) -> None:
        self.source_lines = ['username = "demo"', 'password = "demo-placeholder"']
        self.candidate: LLMFindingCandidate = {
            "vulnerability_name": "Hardcoded password",
            "description": "The password is embedded in the source.",
            "severity": "LOW",
            "confidence": "HIGH",
            "line_number": 2,
            "cwe_id": "CWE-259",
            "evidence": 'password = "demo-placeholder"',
        }

    def assert_invalid_field(self, field: str, values: tuple[object, ...]) -> None:
        for value in values:
            with self.subTest(field=field, value=value):
                candidate = {**self.candidate, field: value}
                with self.assertRaises(ValueError):
                    validate_and_convert_finding(candidate, self.source_lines)

    def test_valid_candidate_constructs_expected_finding(self) -> None:
        self.assertEqual(
            validate_and_convert_finding(self.candidate, self.source_lines),
            Finding(
                vulnerability_name="Hardcoded password",
                description="The password is embedded in the source.",
                severity="LOW",
                confidence="HIGH",
                line_number=2,
                cwe_id="CWE-259",
                analysis_source="llm",
            ),
        )

    def test_all_allowed_levels_and_first_line(self) -> None:
        for level in ("LOW", "MEDIUM", "HIGH"):
            with self.subTest(level=level):
                candidate = {
                    **self.candidate,
                    "severity": level,
                    "confidence": level,
                    "line_number": 1,
                    "evidence": 'username = "demo"',
                }
                finding = validate_and_convert_finding(candidate, self.source_lines)
                self.assertEqual((finding.severity, finding.confidence), (level, level))
                self.assertEqual(finding.line_number, 1)

    def test_missing_required_fields_raise_value_error(self) -> None:
        for field in self.candidate:
            with self.subTest(field=field):
                candidate = dict(self.candidate)
                del candidate[field]
                with self.assertRaises(ValueError):
                    validate_and_convert_finding(candidate, self.source_lines)

    def test_non_object_candidate_raises_value_error(self) -> None:
        for candidate in (None, []):
            with self.subTest(candidate=candidate):
                with self.assertRaises(ValueError):
                    validate_and_convert_finding(candidate, self.source_lines)

    def test_unexpected_fields_are_rejected(self) -> None:
        candidate = {**self.candidate, "analysis_source": "bandit"}
        with self.assertRaises(ValueError):
            validate_and_convert_finding(candidate, self.source_lines)

    def test_invalid_names_and_descriptions(self) -> None:
        for field in ("vulnerability_name", "description"):
            self.assert_invalid_field(field, ("", " \t\n", 123, None))

    def test_invalid_severity_and_confidence(self) -> None:
        for field in ("severity", "confidence"):
            self.assert_invalid_field(field, ("CRITICAL", "low", ["HIGH"], None))

    def test_invalid_line_numbers(self) -> None:
        self.assert_invalid_field("line_number", (-1, 0, 3, True, False, 2.0, "2", None))

    def test_empty_source_has_no_valid_line_numbers(self) -> None:
        with self.assertRaises(ValueError):
            validate_and_convert_finding(self.candidate, [])

    def test_accepts_nullable_cwe(self) -> None:
        candidate = {**self.candidate, "cwe_id": None}
        self.assertIsNone(validate_and_convert_finding(candidate, self.source_lines).cwe_id)

    def test_invalid_cwe_identifiers(self) -> None:
        self.assert_invalid_field(
            "cwe_id", ("", "CWE-0", "CWE-0259", "cwe-259", "CWE-259\n", 259, {})
        )

    def test_invalid_or_hallucinated_evidence(self) -> None:
        self.assert_invalid_field("evidence", ("", " \t", None, 5, 'password = "made-up"'))

    def test_evidence_on_wrong_line(self) -> None:
        self.assert_invalid_field("line_number", (1,))
