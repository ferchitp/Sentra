from collections.abc import Iterable, Mapping
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, FiniteFloat, field_validator, model_validator
from pydantic_core import PydanticCustomError

from .analyzers.hybrid_matching import MatchReason
from .analyzers.llm_reviewer import MAX_SOURCE_BYTES, ScanOutcome
from .analyzers.llm_schema import FindingLevel


AnalysisMode = Literal["bandit", "llm", "hybrid"]



class ScanRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    mode: AnalysisMode
    source: str

    @field_validator("source")
    @classmethod
    def validate_source(cls, source: str) -> str:
        # Reject empty source
        if not source.strip():
            raise ValueError("Source must not be empty")

        # Encode the source as UTF-8
        try:
            encoded_source = source.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Source contains invalid Unicode") from None

        # Exactly 16,384 bytes is allowed.
        if len(encoded_source) > MAX_SOURCE_BYTES:
            raise PydanticCustomError(
                "source_too_large",
                "Source exceeds the maximum allowed size"
            )

        return source



_PUBLIC_FIELDS = ("mode", "source")
_PUBLIC_ERROR_CODES = (
    "missing",
    "literal_error",
    "string_type",
    "string_unicode",
    "extra_forbidden",
    "value_error",
    "source_too_large",
)


def public_scan_validation_errors(
    errors: Iterable[Mapping[str, object]],
) -> list[dict[str, str | None]]:
    """Project validation errors onto fixed, safe fields for a future API response."""
    public_errors = []
    for error in errors:
        location = error.get("loc")
        field = location[-1] if isinstance(location, (list, tuple)) and location else None
        code = error.get("type")
        public_errors.append(
            {
                "field": field if field in _PUBLIC_FIELDS else None,
                "code": code if code in _PUBLIC_ERROR_CODES else "invalid_request",
            }
        )
    return public_errors


EngineName = Literal["bandit", "llm"]
EngineOutcome = ScanOutcome | Literal["scanner_error", "execution_error"]
ResultOutcome = Literal["complete", "partial", "failed"]
NonnegativeInteger = Annotated[int, Field(ge=0)]
Latency = Annotated[FiniteFloat, Field(ge=0)]
FindingRating = FindingLevel | Literal["UNDEFINED"]
CWEIdentifier = Annotated[str, Field(pattern=r"^CWE-(0|[1-9][0-9]*)$")]


class ResponseModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", from_attributes=True)


class FindingResponse(ResponseModel):
    vulnerability_name: str
    description: str
    severity: FindingRating
    confidence: FindingRating
    line_number: Annotated[int, Field(ge=1)]
    cwe_id: CWEIdentifier | None
    analysis_source: EngineName
    evidence: Annotated[str, Field(pattern=r"\S")] | None = None


class EngineResponse(ResponseModel):
    outcome: EngineOutcome
    latency_seconds: Latency | None
    findings: list[FindingResponse] | None

    @model_validator(mode="after")
    def check_findings_availability(self) -> Self:
        if (self.outcome == "success") != (self.findings is not None):
            raise ValueError("Successful engines require a findings list; failed engines require null.")
        return self


class EngineResponses(ResponseModel):
    bandit: EngineResponse | None = None
    llm: EngineResponse | None = None


class BanditOnlyResponse(ResponseModel):
    origin: Literal["bandit_only"]
    bandit_index: NonnegativeInteger


class LLMOnlyResponse(ResponseModel):
    origin: Literal["llm_only"]
    llm_index: NonnegativeInteger


class SharedFindingResponse(ResponseModel):
    origin: Literal["shared"]
    bandit_index: NonnegativeInteger
    llm_index: NonnegativeInteger
    match_reason: MatchReason
    severity_disagreement: bool


CombinedFindingResponse = Annotated[
    BanditOnlyResponse | LLMOnlyResponse | SharedFindingResponse,
    Field(discriminator="origin"),
]


class TokenUsageResponse(ResponseModel):
    input_tokens: NonnegativeInteger
    output_tokens: NonnegativeInteger
    cached_input_tokens: NonnegativeInteger

    @model_validator(mode="after")
    def check_cached_usage(self) -> Self:
        if self.cached_input_tokens > self.input_tokens:
            raise ValueError("Cached token usage cannot exceed input token usage.")
        return self


class ScanMetadataResponse(ResponseModel):
    latency_seconds: Latency
    requested_model: str | None = None
    returned_model: str | None = None
    prompt_version: str | None = None
    matching_rule_version: str | None = None
    cwe_relationship_version: str | None = None
    usage: TokenUsageResponse | None = None
    estimated_cost_nanodollars: NonnegativeInteger | None = None
    reported_cost_nanodollars: NonnegativeInteger | None = None


class ScanResponse(ResponseModel):
    mode: AnalysisMode
    outcome: ResultOutcome
    engines: EngineResponses
    findings: list[CombinedFindingResponse]
    metadata: ScanMetadataResponse

    @model_validator(mode="after")
    def check_engine_results(self) -> Self:
        reports = {}
        successes = 0
        for name in ("bandit", "llm"):
            engine = getattr(self.engines, name)
            if (engine is not None) != (self.mode in (name, "hybrid")):
                raise ValueError("Engine results must correspond to the requested mode.")
            if engine is not None and engine.outcome == "success":
                successes += 1
            reports[name] = engine.findings if engine is not None and engine.findings else []
            if any(finding.analysis_source != name for finding in reports[name]):
                raise ValueError("Original findings must belong to their reported engine.")

        expected = "complete" if successes == (2 if self.mode == "hybrid" else 1) else (
            "partial" if successes else "failed"
        )
        if self.outcome != expected:
            raise ValueError("Scan outcome must agree with the engine outcomes.")

        used = {"bandit": set(), "llm": set()}
        for entry in self.findings:
            for name in ("bandit", "llm"):
                index = getattr(entry, f"{name}_index", None)
                if index is None:
                    continue
                if index >= len(reports[name]) or index in used[name]:
                    raise ValueError("A finding reference must identify an unused original report.")
                used[name].add(index)
            if isinstance(entry, SharedFindingResponse):
                bandit = reports["bandit"][entry.bandit_index]
                llm = reports["llm"][entry.llm_index]
                if entry.severity_disagreement != (bandit.severity != llm.severity):
                    raise ValueError("Severity disagreement must reflect the original ratings.")
        if any(len(used[name]) != len(reports[name]) for name in used):
            raise ValueError("The combined findings must include every original report.")
        return self
