from typing import Annotated, Literal

import uvicorn
from fastapi import FastAPI, Header, Request, Response
from fastapi.exceptions import RequestValidationError, ResponseValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Receive, Scope, Send

from .api_models import ScanRequest, ScanResponse, public_scan_validation_errors
from .scan_service import ScanService, ScanServiceError


MAX_REQUEST_BYTES = 128 * 1024
LOCAL_FRONTEND_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")
_SERVICE_STATUS = {
    "invalid_idempotency_key": 422,
    "idempotency_conflict": 409,
    "scan_in_progress": 409,
    "scan_capacity_exhausted": 429,
    "idempotency_cache_full": 429,
    "scan_execution_failed": 500,
}


def _error(status: int, code: str, details: list[dict[str, str | None]] | None = None) -> JSONResponse:
    body: dict[str, object] = {"error": code}
    if details is not None:
        body["details"] = details
    return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})


class _LocalCORSMiddleware(CORSMiddleware):
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            headers = Headers(scope=scope)
            origins = headers.getlist("origin")
            # Swagger requests from this backend's own origin need no CORS grant.
            same_origin = f'{scope["scheme"]}://{headers.get("host", "")}'
            if origins and (
                len(origins) != 1 or origins[0] not in (*LOCAL_FRONTEND_ORIGINS, same_origin)
            ):
                await _error(403, "origin_not_allowed")(scope, receive, send)
                return
        await super().__call__(scope, receive, send)


class _ScanContentTypeMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] == "POST" and scope["path"] == "/api/scan":
            content_types = Headers(scope=scope).getlist("content-type")
            if len(content_types) != 1 or content_types[0].partition(";")[0].strip().lower() != "application/json":
                await _error(415, "json_required")(scope, receive, send)
                return
        await self.app(scope, receive, send)


def create_app(service: ScanService | None = None) -> FastAPI:
    scan_service = service if service is not None else ScanService()
    application = FastAPI(
        title="Sentra Security Analysis API",
        version="0.1.0",
        redirect_slashes=False,
        telemetry={"tracing": False, "metrics": False, "logs": False, "auto_configure": False},
    )
    application.add_middleware(_ScanContentTypeMiddleware)
    application.add_middleware(
        _LocalCORSMiddleware,
        allow_origins=LOCAL_FRONTEND_ORIGINS,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Idempotency-Key"],
    )
    application.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])

    @application.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, exc: RequestValidationError) -> JSONResponse:
        public_errors = public_scan_validation_errors(exc.errors())
        if any(error["code"] == "source_too_large" for error in public_errors):
            return _error(413, "source_too_large", public_errors)
        return _error(422, "invalid_request", public_errors)

    @application.exception_handler(ResponseValidationError)
    async def invalid_response(_request: Request, _exc: ResponseValidationError) -> JSONResponse:
        return _error(500, "scan_execution_failed")

    @application.exception_handler(HTTPException)
    async def http_error(_request: Request, exc: HTTPException) -> JSONResponse:
        codes = {400: "invalid_request", 404: "not_found", 405: "method_not_allowed", 413: "request_too_large"}
        return _error(exc.status_code, codes.get(exc.status_code, "request_failed"))

    @application.get("/health")
    async def health() -> dict[str, Literal["ok"]]:
        """Check that the local server is running without starting a scan."""
        return {"status": "ok"}

    @application.post(
        "/api/scan",
        response_model=ScanResponse,
        max_body_size=MAX_REQUEST_BYTES,
        responses={
            400: {"description": "Unreadable request body"},
            403: {"description": "Browser origin is not allowed"},
            409: {"description": "Idempotency key conflict or scan in progress"},
            413: {"description": "Request body or decoded source exceeds its size limit"},
            415: {"description": "Content-Type must be application/json"},
            422: {"description": "Invalid request or idempotency key"},
            429: {"description": "Scan capacity or retry cache is full"},
            500: {"description": "The scan could not be completed"},
        },
    )
    def scan(
        payload: ScanRequest,
        request: Request,
        response: Response,
        idempotency_key: Annotated[
            str | None,
            Header(alias="Idempotency-Key", description="Required for LLM and hybrid scans. Reuse on retry."),
        ] = None,
    ) -> ScanResponse | JSONResponse:
        """Analyze Python source and return findings with per-engine outcomes."""
        if payload.mode != "bandit" and len(request.headers.getlist("idempotency-key")) > 1:
            return _error(422, "invalid_idempotency_key")
        try:
            # FastAPI runs this sync route in a thread. The service owns admission
            # and cleanup inside that thread, including after client cancellation.
            result = scan_service.scan(payload, idempotency_key=idempotency_key)
        except ScanServiceError as exc:
            return _error(_SERVICE_STATUS[exc.code], exc.code)
        except Exception:
            return _error(500, "scan_execution_failed")
        response.headers["Cache-Control"] = "no-store"
        return result

    return application


app = create_app()


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000, workers=1, proxy_headers=False, access_log=False)
