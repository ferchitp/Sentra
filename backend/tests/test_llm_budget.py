import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier

from backend.app.analyzers.llm_budget import (
    DEFAULT_LIMIT_NANODOLLARS,
    BudgetError,
    BudgetExceededError,
    LLMBudget,
    estimate_request_cost_nanodollars,
    usage_cost_nanodollars,
)


class TestLLMBudget(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.path = Path(directory) / "ledger.sqlite3"

    def test_prices_input_cached_input_and_output(self) -> None:
        self.assertEqual(usage_cost_nanodollars(1_000_000, 1_000_000), 5_250_000_000)
        self.assertEqual(
            usage_cost_nanodollars(1_000_000, 0, cached_input_tokens=1_000_000),
            75_000_000,
        )
        self.assertEqual(usage_cost_nanodollars(10, 2, cached_input_tokens=3), 14_475)

    def test_estimate_includes_source_instructions_schema_and_output_cap(self) -> None:
        baseline = dict(instructions="", source_input="", response_format={}, max_output_tokens=16)
        cost = estimate_request_cost_nanodollars(**baseline)
        self.assertGreater(cost, usage_cost_nanodollars(512, 16))
        for field, value in (
            ("instructions", "Review the code."),
            ("source_input", "name = 'café'"),
            ("response_format", {"type": "json_schema"}),
        ):
            with self.subTest(field=field):
                self.assertGreater(
                    estimate_request_cost_nanodollars(**{**baseline, field: value}), cost
                )
        self.assertEqual(
            estimate_request_cost_nanodollars(**{**baseline, "max_output_tokens": 17}),
            cost + 4_500,
        )

    def test_default_limit(self) -> None:
        self.assertEqual(LLMBudget(self.path).limit_nanodollars, 8_000_000_000)
        self.assertEqual(DEFAULT_LIMIT_NANODOLLARS, 8_000_000_000)

    def test_reservation_and_exhausted_budget(self) -> None:
        budget = LLMBudget(self.path, limit_nanodollars=10_000)
        self.assertEqual(budget.accounted_nanodollars(), 0)
        budget.reserve(10_000)
        with self.assertRaises(BudgetExceededError):
            budget.reserve(1)
        self.assertEqual(budget.accounted_nanodollars(), 10_000)

    def test_reconciliation_releases_unused_amount_and_is_idempotent(self) -> None:
        budget = LLMBudget(self.path, limit_nanodollars=10_000)
        reservation = budget.reserve(10_000)
        for _ in range(2):
            self.assertEqual(budget.reconcile(reservation, input_tokens=2, output_tokens=1), 6_000)
        budget.reserve(4_000)
        self.assertEqual(budget.accounted_nanodollars(), 10_000)
        with self.assertRaises(BudgetError):
            budget.reconcile(reservation, input_tokens=3, output_tokens=1)

    def test_reported_usage_above_estimate_blocks_further_requests(self) -> None:
        budget = LLMBudget(self.path, limit_nanodollars=3_000)
        reservation = budget.reserve(2_000)
        budget.reconcile(reservation, input_tokens=0, output_tokens=1)
        self.assertEqual(budget.accounted_nanodollars(), 4_500)
        with self.assertRaises(BudgetExceededError):
            budget.reserve(1)

    def test_restart_retains_unknown_usage_and_reconciled_cost(self) -> None:
        budget = LLMBudget(self.path, limit_nanodollars=12_000)
        budget.reserve(6_000)
        known = budget.reserve(6_000)
        budget.reconcile(known, input_tokens=2, output_tokens=0)
        reopened = LLMBudget(self.path, limit_nanodollars=12_000)
        self.assertEqual(reopened.accounted_nanodollars(), 7_500)
        with self.assertRaises(BudgetExceededError):
            reopened.reserve(4_501)

    def test_concurrent_reservations_share_one_limit(self) -> None:
        start = Barrier(8, timeout=5)

        def attempt() -> bool:
            start.wait()
            budget = LLMBudget(self.path, limit_nanodollars=10_000)
            try:
                budget.reserve(3_000)
            except BudgetExceededError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=8) as executor:
            accepted = list(executor.map(lambda _: attempt(), range(8)))
        self.assertEqual(sum(accepted), 3)
        self.assertEqual(LLMBudget(self.path).accounted_nanodollars(), 9_000)

    def test_invalid_usage_and_unknown_id_preserve_reservation(self) -> None:
        budget = LLMBudget(self.path)
        reservation = budget.reserve(10_000)
        for counts in ((-1, 0, 0), (True, 0, 0), (1, 0, 2)):
            with self.subTest(counts=counts), self.assertRaises(ValueError):
                budget.reconcile(
                    reservation, input_tokens=counts[0], output_tokens=counts[1],
                    cached_input_tokens=counts[2],
                )
        with self.assertRaises(BudgetError):
            budget.reconcile("unknown", input_tokens=1, output_tokens=1)
        self.assertEqual(budget.accounted_nanodollars(), 10_000)

    def test_corrupted_and_empty_existing_ledgers_fail_closed(self) -> None:
        for contents in (b"damaged record", b""):
            with self.subTest(contents=contents):
                self.path.write_bytes(contents)
                with self.assertRaises(BudgetError):
                    LLMBudget(self.path)
                self.assertEqual(self.path.read_bytes(), contents)

    def test_deleted_ledger_is_not_recreated_by_active_guard(self) -> None:
        budget = LLMBudget(self.path)
        self.path.unlink()
        with self.assertRaises(BudgetError):
            budget.reserve(1)
        self.assertFalse(self.path.exists())
