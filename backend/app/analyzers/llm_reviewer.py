import json
from contextlib import ExitStack
from dataclasses import dataclass, replace
from time import perf_counter
from typing import Literal

from openai import APIConnectionError, APIResponseValidationError, APITimeoutError, OpenAI, OpenAIError

from .llm_budget import (
    BudgetError,
    BudgetExceededError,
    LLMBudget,
    estimate_request_cost_nanodollars,
)
from .llm_prompt import PROMPT_VERSION, build_review_prompt
from .llm_schema import LLM_REVIEW_FORMAT, validate_and_convert_finding
from .models import Finding


MODEL = "gpt-5.4-mini-2026-03-17"
MAX_SOURCE_BYTES = 16 * 1024
MAX_OUTPUT_TOKENS = 1_024
REQUEST_TIMEOUT_SECONDS = 30.0

ScanOutcome = Literal[
    "success",
    "invalid_source",
    "source_too_large",
    "budget_exhausted",
    "budget_error",
    "timeout",
    "api_error",
    "refused",
    "incomplete",
    "invalid_response",
    "validation_failed",
]


@dataclass(frozen=True)
class FindingWithEvidence:
    finding: Finding
    evidence: str


@dataclass(frozen=True)
class TokenUsage:
    input_tokens: int
    output_tokens: int
    cached_input_tokens: int


@dataclass(frozen=True)
class APIDiagnostic:
    stage: Literal["client_setup", "request"]
    exception_type: str
    http_status: int | None
    error_code: str | None
    parameter: str | None
    message: str


_ERROR_CODES = {
    "incorrect_api_key": "OpenAI rejected the API credential.",
    "invalid_api_key": "OpenAI rejected the API credential.",
    "insufficient_quota": "The API project has insufficient available quota.",
    "model_not_found": "The requested model is unavailable to this API project.",
    "rate_limit_exceeded": "The API project hit a rate limit.",
    "invalid_json_schema": "OpenAI rejected the structured output schema.",
    "invalid_value": "OpenAI rejected a request parameter value.",
    "unsupported_parameter": "OpenAI rejected an unsupported request parameter.",
    "missing_required_parameter": "OpenAI reported a missing request parameter.",
}
_REQUEST_PARAMETERS = {
    "model", "input", "instructions", "reasoning.effort", "max_output_tokens",
    "store", "text.format", "text.format.schema",
}
_HTTP_MESSAGES = {
    400: "OpenAI rejected the request parameters.",
    401: "OpenAI could not authenticate the request.",
    403: "OpenAI denied access to this request.",
    404: "OpenAI could not find the requested resource.",
    429: "OpenAI rejected the request due to rate or quota limits.",
}


def _api_diagnostic(
    error: Exception, stage: Literal["client_setup", "request"]
) -> APIDiagnostic:
    status = getattr(error, "status_code", None)
    if type(status) is not int or not 100 <= status <= 599:
        status = None
    code = getattr(error, "code", None)
    code = code if isinstance(code, str) and code in _ERROR_CODES else None
    parameter = getattr(error, "param", None)
    parameter = parameter if isinstance(parameter, str) and parameter in _REQUEST_PARAMETERS else None

    # Remote error text can echo credentials or submitted data. Use fixed messages.
    if stage == "client_setup":
        message = "The OpenAI client could not initialize. Check the terminal's API configuration."
    elif isinstance(error, APITimeoutError):
        message = "The OpenAI request timed out."
    elif isinstance(error, APIConnectionError):
        message = "The SDK could not connect to OpenAI."
    elif isinstance(error, (APIResponseValidationError, json.JSONDecodeError)):
        message = "The SDK could not decode a usable OpenAI response."
    elif code is not None:
        message = _ERROR_CODES[code]
    else:
        message = _HTTP_MESSAGES.get(status, "The OpenAI request failed.")
    return APIDiagnostic(stage, type(error).__name__, status, code, parameter, message)


@dataclass(frozen=True)
class ReviewResult:
    outcome: ScanOutcome
    latency_seconds: float
    findings: tuple[FindingWithEvidence, ...] = ()
    requested_model: str = MODEL
    returned_model: str | None = None
    prompt_version: str = PROMPT_VERSION
    usage: TokenUsage | None = None
    estimated_cost_nanodollars: int | None = None
    reported_cost_nanodollars: int | None = None
    diagnostic: APIDiagnostic | None = None


def review_python_source(
    source: str, *, client: OpenAI | None = None, budget: LLMBudget | None = None
) -> ReviewResult:
    """Review source text and return findings or an explicit failure outcome."""
    started = perf_counter()
    result = ReviewResult(outcome="invalid_source", latency_seconds=0.0)

    def finish(
        outcome: ScanOutcome, findings: tuple[FindingWithEvidence, ...] = ()
    ) -> ReviewResult:
        return replace(
            result, outcome=outcome, findings=findings, latency_seconds=perf_counter() - started
        )

    try:
        source_size = len(source.encode("utf-8"))
    except UnicodeEncodeError:
        return finish("invalid_source")
    if source_size > MAX_SOURCE_BYTES:
        return finish("source_too_large")

    prompt = build_review_prompt(source)
    estimate = estimate_request_cost_nanodollars(
        instructions=prompt.instructions,
        source_input=prompt.input,
        response_format=LLM_REVIEW_FORMAT,
        max_output_tokens=MAX_OUTPUT_TOKENS,
    )
    result = replace(result, prompt_version=prompt.version, estimated_cost_nanodollars=estimate)

    api_stage: Literal["client_setup", "request"] = "client_setup"
    try:
        with ExitStack() as stack:
            if client is None:
                request_client = stack.enter_context(
                    OpenAI(
                        base_url="https://api.openai.com/v1",
                        timeout=REQUEST_TIMEOUT_SECONDS,
                        max_retries=0,
                    )
                )
            else:
                request_client = client.with_options(timeout=REQUEST_TIMEOUT_SECONDS, max_retries=0)
            ledger = budget if budget is not None else LLMBudget()
            reservation_id = ledger.reserve(estimate)
            api_stage = "request"
            response = request_client.responses.create(
                model=MODEL,
                instructions=prompt.instructions,
                input=prompt.input,
                text={"format": LLM_REVIEW_FORMAT},
                reasoning={"effort": "none"},
                max_output_tokens=MAX_OUTPUT_TOKENS,
                store=False,
            )
    except BudgetExceededError:
        return finish("budget_exhausted")
    except BudgetError:
        return finish("budget_error")
    except APITimeoutError as exc:
        result = replace(result, diagnostic=_api_diagnostic(exc, api_stage))
        return finish("timeout")
    except (APIResponseValidationError, json.JSONDecodeError) as exc:
        result = replace(result, diagnostic=_api_diagnostic(exc, api_stage))
        return finish("invalid_response")
    except OpenAIError as exc:
        result = replace(result, diagnostic=_api_diagnostic(exc, api_stage))
        return finish("api_error")

    result = replace(result, returned_model=response.model)
    if response.usage is not None:
        details = response.usage.input_tokens_details
        usage = TokenUsage(
            response.usage.input_tokens,
            response.usage.output_tokens,
            details.cached_tokens if details is not None else 0,
        )
        result = replace(result, usage=usage)
        try:
            cost = ledger.reconcile(
                reservation_id,
                input_tokens=usage.input_tokens,
                output_tokens=usage.output_tokens,
                cached_input_tokens=usage.cached_input_tokens,
            )
        except BudgetError:
            return finish("budget_error")
        except ValueError:
            return finish("invalid_response")
        result = replace(result, reported_cost_nanodollars=cost)

    if response.status == "incomplete":
        return finish("incomplete")
    if response.status == "failed":
        return finish("api_error")
    if response.status != "completed" or response.model != MODEL:
        return finish("invalid_response")
    if any(
        part.type == "refusal"
        for item in response.output
        if item.type == "message"
        for part in item.content
    ):
        return finish("refused")

    try:
        payload = json.loads(response.output_text)
    except (ValueError, TypeError, RecursionError):
        return finish("invalid_response")
    if not isinstance(payload, dict) or set(payload) != {"findings"}:
        return finish("invalid_response")
    if not isinstance(payload["findings"], list):
        return finish("invalid_response")

    try:
        findings = tuple(
            FindingWithEvidence(
                finding=validate_and_convert_finding(candidate, prompt.source_lines),
                evidence=candidate["evidence"],
            )
            for candidate in payload["findings"]
        )
    except ValueError:
        return finish("validation_failed")
    return finish("success", findings)
