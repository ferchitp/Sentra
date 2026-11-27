"""Persistent local spending estimates for GPT-5.4 mini standard text requests.

This guard covers requests reserved through one shared ledger. It is independent
of OpenAI billing and cannot enforce an account-wide spending limit.
"""

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4


NANODOLLARS_PER_DOLLAR = 1_000_000_000
DEFAULT_LIMIT_NANODOLLARS = 8 * NANODOLLARS_PER_DOLLAR
DEFAULT_LEDGER_PATH = Path(__file__).resolve().parents[2] / ".runtime" / "llm_budget.sqlite3"
_MAX_SQLITE_INTEGER = (1 << 63) - 1
_REQUEST_OVERHEAD_TOKENS = 512


class BudgetError(RuntimeError):
    """The local ledger could not safely authorize or account for a request."""


class BudgetExceededError(BudgetError):
    """The proposed reservation would exceed the local limit."""


def usage_cost_nanodollars(
    input_tokens: int, output_tokens: int, *, cached_input_tokens: int = 0
) -> int:
    """Price reported tokens at GPT-5.4 mini's standard text rates."""
    counts = (input_tokens, output_tokens, cached_input_tokens)
    if any(type(count) is not int or count < 0 for count in counts):
        raise ValueError("Token counts must be nonnegative integers.")
    if cached_input_tokens > input_tokens:
        raise ValueError("Cached tokens cannot exceed total input tokens.")
    return (
        (input_tokens - cached_input_tokens) * 750
        + cached_input_tokens * 75
        + output_tokens * 4_500
    )


def estimate_request_cost_nanodollars(
    *, instructions: str, source_input: str, response_format: dict, max_output_tokens: int
) -> int:
    """Budget one token per ASCII JSON byte plus headroom for service framing."""
    if type(max_output_tokens) is not int or max_output_tokens <= 0:
        raise ValueError("The output token cap must be a positive integer.")
    payload = json.dumps(
        {"instructions": instructions, "input": source_input, "text": {"format": response_format}},
        ensure_ascii=True,
    )
    return usage_cost_nanodollars(len(payload) + _REQUEST_OVERHEAD_TOKENS, max_output_tokens)


class LLMBudget:
    """Use the same local ledger path and limit for all reviewer workers."""

    def __init__(
        self,
        path: Path = DEFAULT_LEDGER_PATH,
        *,
        limit_nanodollars: int = DEFAULT_LIMIT_NANODOLLARS,
    ) -> None:
        if type(limit_nanodollars) is not int or not 0 <= limit_nanodollars <= _MAX_SQLITE_INTEGER:
            raise ValueError("The spending limit must be a nonnegative SQLite integer.")
        self.path = Path(path).absolute()
        self.limit_nanodollars = limit_nanodollars
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not self.path.exists():
                self._initialize()
            with self._transaction() as connection:
                if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise BudgetError("The local spending ledger failed its integrity check.")
                connection.execute("SELECT id, reserved, actual FROM reservations LIMIT 0")
        except (OSError, sqlite3.Error) as exc:
            raise BudgetError("Could not open the local spending ledger.") from exc

    def _initialize(self) -> None:
        # Publish a complete database atomically. A competing initializer can win
        # the race without either process overwriting the other one's ledger.
        with TemporaryDirectory(dir=self.path.parent) as directory:
            draft = Path(directory) / "ledger.sqlite3"
            connection = sqlite3.connect(draft)
            try:
                with connection:
                    connection.execute(
                        """CREATE TABLE reservations (
                            id TEXT PRIMARY KEY NOT NULL,
                            reserved INTEGER NOT NULL CHECK (reserved > 0),
                            actual INTEGER CHECK (actual >= 0)
                        ) STRICT"""
                    )
            finally:
                connection.close()
            draft.chmod(0o600)
            try:
                os.link(draft, self.path)
            except FileExistsError:
                pass

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        try:
            connection = sqlite3.connect(f"{self.path.as_uri()}?mode=rw", uri=True, timeout=5)
            try:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    yield connection
            finally:
                connection.close()
        except sqlite3.Error as exc:
            raise BudgetError("Could not update the local spending ledger safely.") from exc

    @staticmethod
    def _total(connection: sqlite3.Connection) -> int:
        return connection.execute(
            "SELECT COALESCE(SUM(COALESCE(actual, reserved)), 0) FROM reservations"
        ).fetchone()[0]

    def accounted_nanodollars(self) -> int:
        """Return reconciled charges plus all outstanding reservations."""
        with self._transaction() as connection:
            return self._total(connection)

    def reserve(self, estimated_nanodollars: int) -> str:
        """Commit a reservation before any potentially billable request."""
        if type(estimated_nanodollars) is not int or estimated_nanodollars <= 0:
            raise ValueError("A reservation must be a positive integer.")
        reservation_id = uuid4().hex
        with self._transaction() as connection:
            if self._total(connection) + estimated_nanodollars > self.limit_nanodollars:
                raise BudgetExceededError("The request exceeds the local spending limit.")
            connection.execute(
                "INSERT INTO reservations (id, reserved) VALUES (?, ?)",
                (reservation_id, estimated_nanodollars),
            )
        return reservation_id

    def reconcile(
        self,
        reservation_id: str,
        *,
        input_tokens: int,
        output_tokens: int,
        cached_input_tokens: int = 0,
    ) -> int:
        """Record known usage; leave the reservation alone if usage is unknown."""
        actual = usage_cost_nanodollars(
            input_tokens, output_tokens, cached_input_tokens=cached_input_tokens
        )
        if actual > _MAX_SQLITE_INTEGER:
            raise ValueError("Reported usage exceeds the ledger's supported range.")
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT actual FROM reservations WHERE id = ?", (reservation_id,)
            ).fetchone()
            if row is None:
                raise BudgetError("Unknown spending reservation.")
            previous = row[0]
            if previous is None:
                connection.execute(
                    "UPDATE reservations SET actual = ? WHERE id = ?", (actual, reservation_id)
                )
            elif previous != actual:
                raise BudgetError("The reservation was already reconciled at a different cost.")
        return actual
