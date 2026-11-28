"""Offline checks for the provisional held-out manifest."""

import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import unittest


DATASETS = Path(__file__).resolve().parents[2] / "datasets"
MANIFEST = json.loads((DATASETS / "held_out" / "pilot_manifest.json").read_text())
SOURCE = MANIFEST["source"]
ALL_CASES = MANIFEST["cases"]
CASES = [case for case in ALL_CASES if case["label_authority"] == "benchmark_defined"]
UPSTREAM = os.getenv("SENTRA_PILOT_UPSTREAM")


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class PilotManifestTests(unittest.TestCase):
    def test_pinned_provenance(self):
        self.assertEqual(SOURCE["revision"], "f1291485808b66e20ddb6b01b10dc71b3df8c8ba")
        self.assertEqual(SOURCE["license"], "GPL-3.0-only")
        self.assertFalse(MANIFEST["frozen"])
        self.assertEqual(MANIFEST["source_limit_bytes"], 16 * 1024)
        self.assertEqual(
            {case["case_id"]: case["sha256"] for case in CASES},
            {
                "OWASP-PY-00064": "8ab91066d9084888be73afd6390d257d358b606cc8de482486587686be44cdb9",
                "OWASP-PY-00415": "23e107c4b9ebcab6cc4f657ace95900cc7b7a5eb26feee839aacc12144ed6fd2",
                "OWASP-PY-00114": "902b815560df0e11675caceee941e31042ebbbcc685cd4a837130ea17f1516bd",
                "OWASP-PY-00128": "12dba5a690b3fbd5dd8b8eb69389be9921c6817a0b77de714d752c2be8c9a97f",
                "OWASP-PY-00072": "d467a06b2d69eed8621effc25f1598cf9a8d65b62a174ab8b26110a80ed77ca4",
                "OWASP-PY-00070": "71adae19edd1cab0c514734d83867ded855e2a2e037a16dd0066c113fab1d531",
                "OWASP-PY-00497": "1517d597c46bd244623bdbcb967aa74253336d18be567d17a5a6360184c5bc60",
                "OWASP-PY-00498": "a92ccffb1fd37ebf832667be2fba4a55f1d21318ad86682e3daac81d4a29c874",
                "OWASP-PY-00258": "3d49a6aa3b7f768e9337051e8360b57296b039941872b499962b571912a8495a",
                "OWASP-PY-00259": "6707fb117844a1493b09c3dcc5f7b9de4d9fcf24f3bd7b9e7ce9897a55838293",
            },
        )

    def test_split_and_group_are_isolated_from_development(self):
        development = sorted((DATASETS / "development").glob("dev-*.py.txt"))
        self.assertEqual(len(development), 4)
        development_hashes = {sha256(path.read_bytes()) for path in development}
        hashes = {case["sha256"] for case in ALL_CASES}
        self.assertEqual(len(hashes), len(ALL_CASES))
        self.assertTrue(hashes.isdisjoint(development_hashes))
        self.assertEqual({case["split"] for case in ALL_CASES}, {"held_out"})
        self.assertEqual(len({case["case_id"] for case in ALL_CASES}), len(ALL_CASES))

    def test_label_authority_and_template_grouping(self):
        expected = {
            "OWASP-PY-00064": ("securecookie", 614, "accepted", [[62, 65]]),
            "OWASP-PY-00415": ("securecookie", 614, "accepted", []),
            "OWASP-PY-00114": ("weakrand", 330, "accepted", [[47, 47]]),
            "OWASP-PY-00128": ("weakrand", 330, "accepted", []),
            "OWASP-PY-00072": ('trustbound', 501, 'accepted', [[49, 49]]),
            "OWASP-PY-00070": ('trustbound', 501, 'accepted', []),
            "OWASP-PY-00497": ('trustbound', 501, 'accepted', [[43, 43]]),
            "OWASP-PY-00498": ('trustbound', 501, 'accepted', []),
            "OWASP-PY-00258": ('redirect', 601, 'accepted', [[40, 40]]),
            "OWASP-PY-00259": ('redirect', 601, 'accepted', []),
        }
        for case in CASES:
            with self.subTest(case=case["case_id"]):
                category, cwe, status, spans = expected[case["case_id"]]
                self.assertEqual(case["label_authority"], "benchmark_defined")
                self.assertEqual(case["category"], category)
                self.assertEqual(case["group_id"], f"owasp-python-{category}-00")
                self.assertEqual(case["cwe_under_test"], cwe)
                self.assertEqual(case["review_status"], status)
                self.assertEqual(
                    case["findings"], [{"cwe": cwe, "spans": spans}] if spans else [],
                )
        cookie = next(case for case in CASES if case["case_id"] == "OWASP-PY-00064")
        self.assertEqual(len(cookie["independent_context_limitations"]), 2)

    def test_weak_randomness_observations_are_unscored(self):
        for case in CASES:
            if case["category"] == "weakrand":
                with self.subTest(case=case["case_id"]):
                    self.assertEqual(
                        case["unscored_observations"],
                        [
                            "The generated token appears in the response body.",
                            "The file does not show a successful remember-me comparison protecting a sensitive operation.",
                        ],
                    )

    def test_annotations_match_declared_scope_and_line_bounds(self):
        self.assertEqual({case["benchmark_vulnerable"] for case in CASES}, {True, False})
        for case in CASES:
            with self.subTest(case=case["case_id"]):
                self.assertEqual(case["path"], f'testcode/{case["upstream_id"]}.py')
                self.assertTrue(0 < case["bytes"] <= MANIFEST["source_limit_bytes"])
                self.assertEqual(bool(case["findings"]), case["benchmark_vulnerable"])
                self.assertTrue(case["rationale"].strip())
                for finding in case["findings"]:
                    self.assertEqual(finding["cwe"], case["cwe_under_test"])
                    self.assertTrue(finding["spans"])
                    for start, end in finding["spans"]:
                        self.assertIs(type(start), int)
                        self.assertIs(type(end), int)
                        self.assertTrue(1 <= start <= end <= case["lines"])

    @unittest.skipUnless(UPSTREAM, "Set SENTRA_PILOT_UPSTREAM to a local upstream Git repository")
    def test_verify_pinned_git_blobs_without_importing_source(self):
        def blob(path):
            return subprocess.check_output(
                ["git", "-C", UPSTREAM, "cat-file", "blob", f'{SOURCE["revision"]}:{path}']
            )

        license_bytes = blob(SOURCE["license_path"])
        label_bytes = blob(SOURCE["labels_path"])
        config_bytes = blob(SOURCE["scoring_config_path"])
        self.assertEqual(sha256(license_bytes), SOURCE["license_sha256"])
        self.assertEqual(sha256(label_bytes), SOURCE["labels_sha256"])
        self.assertEqual(sha256(config_bytes), SOURCE["scoring_config_sha256"])
        self.assertIn(
            f'expectedresults: {SOURCE["labels_path"]}',
            config_bytes.decode("utf-8").splitlines(),
        )
        rows = label_bytes.decode("utf-8").splitlines()
        for case in CASES:
            with self.subTest(case=case["case_id"]):
                raw = blob(case["path"])
                source = raw.decode("utf-8")
                self.assertEqual(sha256(raw), case["sha256"])
                self.assertEqual(len(raw), case["bytes"])
                self.assertEqual(len(source.splitlines()), case["lines"])
                self.assertIn(
                    f'{case["upstream_id"]},{case["category"]},'
                    f'{str(case["benchmark_vulnerable"]).lower()},{case["cwe_under_test"]}',
                    rows,
                )
                ast.parse(source, feature_version=(3, 11))
