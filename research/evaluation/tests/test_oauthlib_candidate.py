"""Offline checks for the admitted OAuthLib source inputs."""

import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import unittest

from backend.app.api_models import ScanRequest


UPSTREAM = os.getenv("SENTRA_OAUTHLIB_UPSTREAM")
SOURCE = "oauthlib/oauth2/rfc6749/grant_types/authorization_code.py"
LICENSE_SHA256 = "0028aa4763a8a0b09ca4c68d585263474cf9aaa6ec69ffbef3a31a9eccdd3b91"
HELD_OUT = Path(__file__).resolve().parents[2] / "datasets" / "held_out"
MANIFEST = json.loads((HELD_OUT / "pilot_manifest.json").read_text())


class OAuthLibCandidateTests(unittest.TestCase):
    def test_admitted_pair_metadata_and_submitted_bytes(self) -> None:
        cases = {
            case["release"]: case
            for case in MANIFEST["cases"]
            if case["label_authority"] == "independently_verified_real_world"
        }
        self.assertEqual(set(cases), {"3.3.1", "4.0.0"})
        self.assertEqual(len(MANIFEST["cases"]), 12)
        self.assertEqual(cases["3.3.1"]["disposition"], "vulnerable")
        self.assertEqual(cases["4.0.0"]["disposition"], "scoped_negative")
        self.assertEqual(cases["3.3.1"]["findings"], [
            {"cwe": 208, "spans": [[47, 49]]},
            {"cwe": 208, "spans": [[61, 61]]},
        ])
        self.assertEqual(cases["4.0.0"]["findings"], [])
        for case in cases.values():
            with self.subTest(case=case["case_id"]):
                self.assertEqual(case["group_id"], "oauthlib-cve-2026-49265")
                self.assertEqual(case["cve"], "CVE-2026-49265")
                self.assertEqual(case["cwe_under_test"], 208)
                self.assertEqual(case["review_status"], "accepted")
                self.assertEqual(case["license"], "BSD-3-Clause")
                self.assertEqual(case["license_sha256"], LICENSE_SHA256)
                license_bytes = (HELD_OUT / case["local_license_path"]).read_bytes()
                self.assertEqual(hashlib.sha256(license_bytes).hexdigest(), LICENSE_SHA256)
                raw = (HELD_OUT / case["submitted_path"]).read_bytes()
                self.assertEqual(len(raw), case["bytes"])
                self.assertEqual(hashlib.sha256(raw).hexdigest(), case["sha256"])
                lines = len(raw.splitlines())
                self.assertEqual(lines, case["lines"])
                self.assertEqual(case["line_mapping"], {
                    "original_start": 1, "original_end": lines,
                    "submitted_start": 1, "submitted_end": lines,
                })
                for mode in ("bandit", "llm", "hybrid"):
                    request = ScanRequest(mode=mode, source=raw.decode("utf-8"))
                    self.assertEqual(request.source.encode("utf-8"), raw)

    @unittest.skipUnless(UPSTREAM, "Set SENTRA_OAUTHLIB_UPSTREAM to a local OAuthLib Git repository")
    def test_pinned_excerpts_preserve_helpers_and_submitted_line_numbers(self) -> None:
        revisions = (
            (
                "a2779c65b3e961f1b49c05a2417c0ae819f3f8c4",
                "0d6931601c4e88a078fb3ccf5f052c035ad6a4bb2171efb9c218e088a7272dc6",
                61,
                1843,
                "abd44e1570d2ac4b6fc48b84915eb54aa76944ba9ca6994b688eda5957459dbd",
                [(47, 49), (61, 61)],
            ),
            (
                "145a9a4690cb4d9de30d15fcc2984e34c49df741",
                "0ec8f0acda8399c04fa054c70020d5f59e303f68f94d21eb7959dd769e0c3212",
                63,
                1907,
                "f9c8bcbe385919c9efeddab5820ffd534540d5dd7d0c862e08d8383bf7108eac",
                [(51, 51), (63, 63)],
            ),
        )
        for revision, file_hash, end, size, excerpt_hash, spans in revisions:
            with self.subTest(revision=revision):
                raw = self.read_blob(revision, SOURCE)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), file_hash)
                self.assertEqual(hashlib.sha256(self.read_blob(revision, "LICENSE")).hexdigest(), LICENSE_SHA256)
                self.assertGreater(len(raw), 16 * 1024)
                excerpt = b"".join(raw.splitlines(keepends=True)[:end])
                self.assertEqual(len(excerpt), size)
                self.assertLessEqual(size, 16 * 1024)
                self.assertEqual(hashlib.sha256(excerpt).hexdigest(), excerpt_hash)
                case = next(case for case in MANIFEST["cases"] if case.get("revision") == revision)
                self.assertEqual(case["full_file_sha256"], file_hash)
                self.assertEqual(case["full_file_bytes"], len(raw))
                self.assertEqual((HELD_OUT / case["submitted_path"]).read_bytes(), excerpt)
                self.assertEqual(excerpt.decode("utf-8").splitlines(), raw.decode("utf-8").splitlines()[:end])

                original_tree = ast.parse(raw, feature_version=(3, 11))
                excerpt_tree = ast.parse(excerpt, feature_version=(3, 11))
                helpers = [node for node in excerpt_tree.body if isinstance(node, ast.FunctionDef)]
                self.assertEqual(
                    [node.name for node in helpers],
                    ["code_challenge_method_s256", "code_challenge_method_plain"],
                )
                self.assertEqual(
                    excerpt_tree.body[-1].end_lineno, end,
                )
                for helper, span in zip(helpers, spans, strict=True):
                    original = next(node for node in original_tree.body if isinstance(node, ast.FunctionDef) and node.name == helper.name)
                    self.assertEqual(ast.dump(helper, include_attributes=True), ast.dump(original, include_attributes=True))
                    result = helper.body[-1]
                    self.assertIsInstance(result, ast.Return)
                    self.assertEqual((result.lineno, result.end_lineno), span)
                    if end == 61:
                        self.assertIsInstance(result.value, ast.Compare)
                        self.assertIsInstance(result.value.ops[0], ast.Eq)
                    else:
                        self.assertIsInstance(result.value, ast.Call)
                        self.assertEqual(ast.unparse(result.value.func), "hmac.compare_digest")

    def read_blob(self, revision: str, path: str) -> bytes:
        return subprocess.check_output(["git", "-C", UPSTREAM, "cat-file", "blob", f"{revision}:{path}"])
