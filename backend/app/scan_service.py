import math
import re
from collections import defaultdict, deque
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from hashlib import sha256
from threading import Lock
from time import monotonic, perf_counter
from typing import Hashable, Literal, TypeVar

from .analyzers.bandit_runner import scan_python_source
from .analyzers.hybrid_analyzer import BanditResult, HybridResult, analyze_python_source, run_bandit
from .analyzers.llm_reviewer import ReviewResult, review_python_source
from .analyzers.models import Finding
from .api_models import (
    BanditOnlyResponse,
    CombinedFindingResponse,
    EngineResponse,
    EngineResponses,
    FindingResponse,
    LLMOnlyResponse,
    ScanMetadataResponse,
    ScanRequest,
    ScanResponse,
    SharedFindingResponse,
    TokenUsageResponse,
)


ServiceErrorCode = Literal[
    "invalid_idempotency_key",
    "idempotency_conflict",
    "scan_in_progress",
    "scan_capacity_exhausted",
    "idempotency_cache_full",
    "scan_execution_failed",
]


class ScanServiceError(RuntimeError):
    """An operation failed with a code safe to expose at the API boundary."""

    def __init__(self, code: ServiceErrorCode) -> None:
        self.code = code
        super().__init__(code)


@dataclass
class _CachedScan:
    fingerprint: bytes
    expires_at: float | None = None  # None means the request is still running.
    response: ScanResponse | None = None


class ScanService:
    """Dispatch scans and coordinate threads within one local backend worker."""

    def __init__(
        self,
        *,
        bandit_scan: Callable[[str], Sequence[Finding]] = scan_python_source,
        llm_review: Callable[[str], ReviewResult] = review_python_source,
        hybrid_scan: Callable[[str], HybridResult] | None = None,
        cache_ttl_seconds: float = 300,
        cache_capacity: int = 64,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        if not math.isfinite(cache_ttl_seconds) or cache_ttl_seconds <= 0:
            raise ValueError("Cache TTL must be finite and positive.")
        if type(cache_capacity) is not int or cache_capacity <= 0:
            raise ValueError("Cache capacity must be a positive integer.")
        self._bandit_scan = bandit_scan
        self._llm_review = llm_review
        self._hybrid_scan = hybrid_scan
        self._cache_ttl_seconds = cache_ttl_seconds
        self._cache_capacity = cache_capacity
        self._clock = clock
        self._lock = Lock()
        self._cache: dict[str, _CachedScan] = {}
        self._active = 0
        self._paid_active = False

    def scan(self, request: ScanRequest, *, idempotency_key: str | None = None) -> ScanResponse:
        paid = request.mode in ("llm", "hybrid")
        key = None
        fingerprint = None
        if paid:
            if idempotency_key is None or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", idempotency_key) is None:
                raise ScanServiceError("invalid_idempotency_key")
            key = idempotency_key
            fingerprint = sha256(f"{request.mode}\0{request.source}".encode("utf-8")).digest()

        with self._lock:
            now = self._clock()
            for expired in [
                key for key, record in self._cache.items()
                if record.expires_at is not None and record.expires_at <= now
            ]:
                del self._cache[expired]
            record = self._cache.get(key) if key is not None else None
            if record is not None:
                if record.fingerprint != fingerprint:
                    raise ScanServiceError("idempotency_conflict")
                if record.expires_at is None:
                    raise ScanServiceError("scan_in_progress")
                if record.response is None:
                    raise ScanServiceError("scan_execution_failed")
                return record.response.model_copy(deep=True)

            if self._active >= 2 or (paid and self._paid_active):
                raise ScanServiceError("scan_capacity_exhausted")
            if key is not None and fingerprint is not None:
                if len(self._cache) >= self._cache_capacity:
                    raise ScanServiceError("idempotency_cache_full")
                record = _CachedScan(fingerprint)
                self._cache[key] = record
            self._active += 1
            self._paid_active |= paid

        cached_response = None
        try:
            response = self._dispatch(request)
            if record is not None:
                cached_response = response.model_copy(deep=True)
            return response
        except Exception:
            raise ScanServiceError("scan_execution_failed") from None
        finally:
            with self._lock:
                self._active -= 1
                if paid:
                    self._paid_active = False
                if record is not None:
                    record.response = cached_response
                    record.expires_at = self._clock() + self._cache_ttl_seconds

    def _dispatch(self, request: ScanRequest) -> ScanResponse:
        started = perf_counter()
        bandit = None
        llm = None
        llm_latency = None
        hybrid = None
        if request.mode == "bandit":
            bandit = run_bandit(request.source, self._bandit_scan)
        elif request.mode == "llm":
            llm = self._llm_review(request.source)
            llm_latency = llm.latency_seconds
        else:
            hybrid = (
                self._hybrid_scan(request.source)
                if self._hybrid_scan is not None
                else analyze_python_source(
                    request.source, bandit_scan=self._bandit_scan, llm_review=self._llm_review
                )
            )
            bandit, llm = hybrid.bandit, hybrid.llm
            llm_latency = hybrid.llm_latency_seconds

        bandit_originals = bandit.findings if bandit and bandit.findings else ()
        llm_originals = llm.findings if llm and llm.outcome == "success" else ()
        engines = EngineResponses(
            bandit=_bandit_response(bandit) if request.mode != "llm" else None,
            llm=EngineResponse(
                outcome=llm.outcome if llm is not None else "execution_error",
                latency_seconds=llm_latency,
                findings=[
                    FindingResponse(**asdict(item.finding), evidence=item.evidence)
                    for item in llm_originals
                ] if llm is not None and llm.outcome == "success" else None,
            ) if request.mode != "bandit" else None,
        )
        findings: list[CombinedFindingResponse]
        if hybrid is not None:
            findings = _hybrid_references(hybrid)
            outcome = hybrid.outcome
        elif request.mode == "bandit":
            findings = [
                BanditOnlyResponse(origin="bandit_only", bandit_index=index)
                for index in range(len(bandit_originals))
            ]
            outcome = "complete" if bandit is not None and bandit.outcome == "success" else "failed"
        else:
            findings = [
                LLMOnlyResponse(origin="llm_only", llm_index=index) for index in range(len(llm_originals))
            ]
            outcome = "complete" if llm is not None and llm.outcome == "success" else "failed"
        return ScanResponse(
            mode=request.mode,
            outcome=outcome,
            engines=engines,
            findings=findings,
            metadata=ScanMetadataResponse(
                latency_seconds=hybrid.latency_seconds if hybrid is not None else perf_counter() - started,
                requested_model=llm.requested_model if llm is not None else None,
                returned_model=llm.returned_model if llm is not None else None,
                prompt_version=llm.prompt_version if llm is not None else None,
                usage=TokenUsageResponse.model_validate(llm.usage) if llm and llm.usage else None,
                estimated_cost_nanodollars=llm.estimated_cost_nanodollars if llm else None,
                reported_cost_nanodollars=llm.reported_cost_nanodollars if llm else None,
                matching_rule_version=hybrid.matching.matching_rule_version if hybrid else None,
                cwe_relationship_version=hybrid.matching.cwe_relationship_version if hybrid else None,
            ),
        )


def _bandit_response(result: BanditResult | None) -> EngineResponse:
    return EngineResponse(
        outcome=result.outcome if result is not None else "execution_error",
        latency_seconds=result.latency_seconds if result is not None else None,
        findings=[FindingResponse.model_validate(item) for item in result.findings]
        if result is not None and result.findings is not None else None,
    )


_FindingKey = TypeVar("_FindingKey", bound=Hashable)


def _finding_indices(findings: Sequence[_FindingKey]) -> dict[_FindingKey, deque[int]]:
    positions: dict[_FindingKey, deque[int]] = defaultdict(deque)
    for index, finding in enumerate(findings):
        positions[finding].append(index)
    return positions


def _hybrid_references(result: HybridResult) -> list[CombinedFindingResponse]:
    bandit_positions = _finding_indices(result.bandit.findings or () if result.bandit else ())
    llm_positions = _finding_indices(
        result.llm.findings if result.llm is not None and result.llm.outcome == "success" else ()
    )
    entries: list[CombinedFindingResponse] = []
    for entry in result.matching.entries:
        if entry.origin == "shared":
            entries.append(SharedFindingResponse(
                origin="shared",
                bandit_index=bandit_positions[entry.bandit].popleft(),
                llm_index=llm_positions[entry.llm].popleft(),
                match_reason=entry.match_reason,
                severity_disagreement=entry.bandit.severity != entry.llm.finding.severity,
            ))
        elif entry.origin == "bandit_only":
            entries.append(BanditOnlyResponse(
                origin="bandit_only", bandit_index=bandit_positions[entry.bandit].popleft()
            ))
        else:
            entries.append(LLMOnlyResponse(
                origin="llm_only", llm_index=llm_positions[entry.llm].popleft()
            ))
    return entries
