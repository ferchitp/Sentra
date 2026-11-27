import unittest
from dataclasses import replace

from backend.app.analyzers.bandit_parser import parse_bandit_finding
from backend.app.analyzers.models import Finding


class TestParseBanditFinding(unittest.TestCase):
    def setUp(self) -> None:
        self.result = {
            "test_name": "hardcoded_password_string",
            "issue_text": "Possible hardcoded password.",
            "issue_severity": "LOW",
            "issue_confidence": "MEDIUM",
            "line_number": 4,
        }
        self.expected = Finding(
            vulnerability_name="hardcoded_password_string",
            description="Possible hardcoded password.",
            severity="LOW",
            confidence="MEDIUM",
            line_number=4,
            cwe_id=None,
            analysis_source="bandit",
        )

    def test_finding_with_cwe_id(self) -> None:
        result = {**self.result, "issue_cwe": {"id": 259}}

        self.assertEqual(
            parse_bandit_finding(result),
            replace(self.expected, cwe_id="CWE-259"),
        )

    def test_finding_without_cwe_information(self) -> None:
        self.assertEqual(parse_bandit_finding(self.result), self.expected)

    def test_finding_with_empty_cwe_dictionary(self) -> None:
        result = {**self.result, "issue_cwe": {}}

        self.assertEqual(parse_bandit_finding(result), self.expected)
