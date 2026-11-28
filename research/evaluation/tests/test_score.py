import unittest
from itertools import permutations

from backend.app.analyzers.models import Finding
from research.evaluation.score import EvaluationCase, GroundTruthFinding, SharedPrediction, score_cases


def finding(cwe: str | None, line: int, source: str = "bandit") -> Finding:
    return Finding("Fixture", "Synthetic report", "LOW", "MEDIUM", line, cwe, source)


class TestScoreCases(unittest.TestCase):
    def test_two_occurrences_in_one_case_with_duplicate_prediction(self) -> None:
        labels = (
            GroundTruthFinding("CWE-208", ((47, 49),)),
            GroundTruthFinding("CWE-208", ((61, 61),)),
        )
        for first_line in (47, 48, 49):
            with self.subTest(first_line=first_line):
                first = finding("CWE-208", first_line)
                second = finding("CWE-208", 61)
                case = EvaluationCase("affected fixture", "complete", labels, (first, first, second))
                score = score_cases([case], mode="exact")
                self.assertEqual(score.scored_cases, 1)
                self.assertEqual((score.true_positives, score.false_positives, score.false_negatives), (2, 1, 0))

                missing_second = EvaluationCase("affected fixture", "complete", labels, (first, first))
                score = score_cases([missing_second], mode="exact")
                self.assertEqual((score.true_positives, score.false_positives, score.false_negatives), (1, 1, 1))

    def test_maximum_matching_reassigns_ambiguous_predictions(self) -> None:
        labels = (
            GroundTruthFinding("CWE-259", ((1, 2),)),
            GroundTruthFinding("CWE-259", ((2, 3),)),
            GroundTruthFinding("CWE-259", ((3, 3),)),
        )
        predictions = tuple(finding("CWE-259", line) for line in (3, 2, 1))
        for label_order in permutations(labels):
            for prediction_order in permutations(predictions):
                score = score_cases([EvaluationCase("ambiguous", "complete", label_order, prediction_order)])
                self.assertEqual((score.true_positives, score.false_positives, score.false_negatives), (3, 0, 0))

    def test_related_and_exact_scores_are_separate(self) -> None:
        for expected, reported in (("CWE-259", "CWE-798"), ("CWE-798", "CWE-259")):
            label = GroundTruthFinding(expected, ((5, 5),))
            case = EvaluationCase("pair", "complete", (label,), (finding(reported, 5), finding(reported, 6)))
            exact = score_cases([case], mode="exact")
            related = score_cases([case], mode="related")
            self.assertEqual((exact.true_positives, exact.false_positives, exact.false_negatives), (0, 2, 1))
            self.assertEqual((related.true_positives, related.false_positives, related.false_negatives), (1, 1, 0))

    def test_duplicate_predictions_are_false_positives(self) -> None:
        label = GroundTruthFinding("CWE-259", ((5, 5),))
        report = finding("CWE-259", 5)
        score = score_cases([EvaluationCase("duplicate", "complete", (label,), (report, report))])
        self.assertEqual((score.true_positives, score.false_positives, score.false_negatives), (1, 1, 0))
        self.assertEqual(score.precision, 0.5)
        self.assertEqual(score.recall, 1)
        self.assertAlmostEqual(score.f1, 2 / 3)

    def test_negative_case_rate_counts_cases_rather_than_alerts(self) -> None:
        cases = [
            EvaluationCase("no alerts", "complete", (), ()),
            EvaluationCase("two alerts", "complete", (), (finding(None, 3), finding("CWE-328", 3))),
        ]
        score = score_cases(cases)
        self.assertEqual(score.false_positives, 2)
        self.assertEqual(score.false_positive_cases, 1)
        self.assertEqual(score.false_positive_rate, 0.5)
        self.assertIsNone(score.recall)

    def test_empty_predictions_leave_labels_as_false_negatives(self) -> None:
        score = score_cases([EvaluationCase("positive", "complete", (GroundTruthFinding("CWE-259", ((1, 1),)),), ())])
        self.assertEqual(score.false_negatives, 1)
        self.assertIsNone(score.precision)
        self.assertEqual(score.recall, 0)
        self.assertEqual(score.f1, 0)

    def test_zero_denominator_metrics_are_undefined(self) -> None:
        score = score_cases([])
        self.assertIsNone(score.precision)
        self.assertIsNone(score.recall)
        self.assertIsNone(score.f1)
        self.assertIsNone(score.false_positive_rate)
        self.assertIsNone(score.coverage)

    def test_shared_entry_is_one_prediction_and_uses_original_reports(self) -> None:
        labels = (GroundTruthFinding("CWE-259", ((5, 5),)), GroundTruthFinding("CWE-798", ((6, 6),)))
        shared = SharedPrediction(finding("CWE-259", 5), finding("CWE-798", 6, "llm"))
        score = score_cases([EvaluationCase("shared", "complete", labels, (shared,))])
        self.assertEqual((score.true_positives, score.false_positives, score.false_negatives), (1, 0, 1))
        wrong = SharedPrediction(finding("CWE-259", 6), finding("CWE-328", 5, "llm"))
        for mode in ("exact", "related"):
            result = score_cases([EvaluationCase("no mixing", "complete", labels[:1], (wrong,))], mode=mode)
            self.assertEqual((result.true_positives, result.false_positives, result.false_negatives), (0, 1, 1))

    def test_partial_and_failed_results_reduce_coverage_without_becoming_negatives(self) -> None:
        label = GroundTruthFinding("CWE-259", ((5, 5),))
        cases = [
            EvaluationCase("scored", "complete", (), ()),
            EvaluationCase("partial", "partial", (label,), (finding("CWE-259", 5),)),
            EvaluationCase("failed", "failed", (), ()),
            EvaluationCase("outside cohort", "complete", (label,), ()),
        ]
        score = score_cases(cases, cohort={"scored"})
        self.assertEqual((score.complete_cases, score.partial_cases, score.failed_cases), (2, 1, 1))
        self.assertEqual(score.scored_cases, 1)
        self.assertEqual(score.negative_cases, 1)
        self.assertEqual(score.false_negatives, 0)
        self.assertEqual(score.coverage, 0.25)
        with self.assertRaises(ValueError):
            score_cases(cases, cohort={"partial"})
