"""Loopback-only FastAPI application and authenticated local endpoints."""

import hmac
import secrets
from collections.abc import Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, TypeVar

from fastapi import Depends, FastAPI, Query, Request
from fastapi import Path as PathArgument
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.security import HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from airhandshake import __version__
from airhandshake.console import print_status
from airhandshake.core.models import FrameEvidence, HandshakeAttempt, VerificationResult
from airhandshake.jobs import JobManager, ServiceError
from airhandshake.reports import PublicLearningReport

from .models import (
    ApiError,
    AttemptsPage,
    CaptureReceipt,
    CaptureResponse,
    ContextRequest,
    JobResponse,
    ReportReceipt,
    ReportRequest,
    SystemResponse,
    VerificationReceipt,
    VerificationRequest,
)
from .upload import receive_capture

API_PREFIX = "/api/v1"
MAX_JSON_BODY = 4096
# One hundred candidates of at most 63 characters fit well below this bound, even when escaped.
MAX_VERIFICATION_BODY = 32 * 1024
Model = TypeVar("Model", bound=BaseModel)


def _invalid_input() -> ServiceError:
    return ServiceError(422, "INVALID_INPUT", "请求内容不符合接口要求。")


def _error(description: str) -> dict:
    """Name error responses explicitly. Python 3.13 renamed some reason phrases FastAPI would use."""
    return {"model": ApiError, "description": description}


def _error_response(error: ServiceError) -> JSONResponse:
    return JSONResponse(error.payload, status_code=error.status)


async def _json_body(request: Request, model: type[Model], limit: int = MAX_JSON_BODY) -> Model:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise _invalid_input()
    body = bytearray()
    try:
        async for chunk in request.stream():
            if len(body) + len(chunk) > limit:
                raise ServiceError(413, "REQUEST_SIZE_LIMIT", "JSON 请求超出大小上限。")
            body.extend(chunk)
        return model.model_validate_json(body)
    except (ValidationError, ClientDisconnect) as error:
        raise _invalid_input() from error


def _inline(node, definitions: dict):
    """Replace local $defs references, which would otherwise point at the OpenAPI root."""
    if isinstance(node, dict):
        reference = node.get("$ref")
        if isinstance(reference, str) and reference.startswith("#/$defs/"):
            return _inline(definitions[reference.removeprefix("#/$defs/")], definitions)
        return {key: _inline(value, definitions) for key, value in node.items()}
    if isinstance(node, list):
        return [_inline(item, definitions) for item in node]
    return node


def _json_schema(model: type[BaseModel]) -> dict:
    schema = model.model_json_schema()
    definitions = schema.pop("$defs", {})
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": _inline(schema, definitions)}},
        }
    }


def create_app(
    *,
    port: int = 8765,
    token: str | None = None,
    web_dir: Path | None = None,
    on_shutdown: Callable[[], None] | None = None,
) -> FastAPI:
    authority = f"127.0.0.1:{port}"
    origin = f"http://{authority}"
    expected_token = (token or secrets.token_urlsafe(32)).encode("ascii")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        jobs = await run_in_threadpool(JobManager)
        app.state.jobs = jobs

        def shutdown() -> None:
            try:
                jobs.close()
            finally:
                if on_shutdown is not None:
                    on_shutdown()

        try:
            print_status(jobs.security_message)
            yield
        finally:
            await run_in_threadpool(shutdown)

    app = FastAPI(
        title="AirHandshake Local API",
        description=(
            "Use the local launch token as HTTP Bearer authentication. "
            "The Host header must match the IPv4 loopback launch address and port. "
            "Write requests also require the matching HTTP Origin."
        ),
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        dependencies=[Depends(HTTPBearer(auto_error=False, scheme_name="LocalToken"))],
        responses={
            401: _error("Unauthorized"),
            403: _error("Forbidden"),
            422: _error("Unprocessable Content"),
        },
    )

    @app.middleware("http")
    async def protect_local_access(request: Request, call_next):
        route = request.url.path
        is_api = route == "/api" or route.startswith("/api/")
        hosts = request.headers.getlist("host")
        origins = request.headers.getlist("origin")
        auth = request.headers.getlist("authorization")
        if hosts != [authority]:
            response = _error_response(
                ServiceError(403, "HOST_FORBIDDEN", "请从本机启动地址访问 AirHandshake。")
            )
        elif is_api and (
            origins not in ([], [origin]) or (request.method not in {"GET", "HEAD"} and not origins)
        ):
            response = _error_response(
                ServiceError(403, "ORIGIN_FORBIDDEN", "请求来源与本机工作台地址不一致。")
            )
        elif is_api and (
            len(auth) != 1
            or not hmac.compare_digest(auth[0].encode("latin-1"), b"Bearer " + expected_token)
        ):
            response = _error_response(
                ServiceError(401, "TOKEN_REQUIRED", "会话已失效，请从启动器重新打开工作台。")
            )
        else:
            response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": (
                    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                    "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
                    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
                ),
            }
        )
        return response

    @app.exception_handler(ServiceError)
    async def service_error(_request: Request, error: ServiceError):
        return _error_response(error)

    @app.exception_handler(RequestValidationError)
    async def invalid_input(_request: Request, _error: RequestValidationError):
        return _error_response(_invalid_input())

    def manager(request: Request) -> JobManager:
        return request.app.state.jobs

    @app.get(f"{API_PREFIX}/system", response_model=SystemResponse)
    def system(request: Request):
        return manager(request).system()

    @app.post(
        f"{API_PREFIX}/captures",
        status_code=202,
        response_model=CaptureReceipt,
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["file"],
                            "properties": {"file": {"type": "string", "format": "binary"}},
                        }
                    }
                },
            }
        },
    )
    async def upload(request: Request):
        jobs = manager(request)
        capture = await run_in_threadpool(jobs.reserve_upload)
        try:
            filename, size, digest = await receive_capture(request, capture.path)
            return await run_in_threadpool(jobs.submit_capture, capture, filename, size, digest)
        finally:
            await run_in_threadpool(jobs.discard_upload, capture)

    @app.get(f"{API_PREFIX}/jobs/{{job_id}}", response_model=JobResponse)
    def job(request: Request, job_id: str):
        return manager(request).job(job_id)

    @app.delete(f"{API_PREFIX}/jobs/{{job_id}}", response_model=JobResponse)
    def cancel(request: Request, job_id: str):
        return manager(request).cancel(job_id)

    @app.get(f"{API_PREFIX}/captures/{{capture_id}}", response_model=CaptureResponse)
    def capture(request: Request, capture_id: str):
        return manager(request).summary(capture_id)

    @app.get(f"{API_PREFIX}/captures/{{capture_id}}/attempts", response_model=AttemptsPage)
    def attempts(
        request: Request,
        capture_id: str,
        offset: Annotated[int, Query(ge=0, le=250_000)] = 0,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ):
        return manager(request).attempts(capture_id, offset, limit)

    @app.get(f"{API_PREFIX}/attempts/{{attempt_id}}", response_model=HandshakeAttempt)
    def attempt(request: Request, attempt_id: str):
        return manager(request).attempt(attempt_id)

    @app.patch(
        f"{API_PREFIX}/attempts/{{attempt_id}}/context",
        response_model=HandshakeAttempt,
        openapi_extra=_json_schema(ContextRequest),
    )
    async def context(request: Request, attempt_id: str):
        data = await _json_body(request, ContextRequest)
        return await run_in_threadpool(
            manager(request).update_context, attempt_id, data.base_context_version, data.ssid_hex
        )

    @app.post(
        f"{API_PREFIX}/attempts/{{attempt_id}}/verification-jobs",
        status_code=202,
        response_model=VerificationReceipt,
        openapi_extra=_json_schema(VerificationRequest),
        responses={
            409: _error("Conflict"),
            413: _error("Content Too Large"),
            429: _error("Too Many Requests"),
        },
    )
    async def verification_job(request: Request, attempt_id: str):
        data = await _json_body(request, VerificationRequest, MAX_VERIFICATION_BODY)
        candidates = [(item.candidate_id, item.passphrase) for item in data.candidates]
        version = data.context_version
        del data
        return await run_in_threadpool(
            manager(request).start_verification, attempt_id, version, candidates
        )

    @app.get(
        f"{API_PREFIX}/verifications/{{verification_id}}",
        response_model=VerificationResult,
        responses={404: _error("Not Found")},
    )
    def verification(request: Request, verification_id: str):
        return manager(request).verification(verification_id)

    @app.get(
        f"{API_PREFIX}/captures/{{capture_id}}/frames/{{frame_number}}",
        response_model=FrameEvidence,
    )
    def frame(
        request: Request,
        capture_id: str,
        frame_number: Annotated[int, PathArgument(ge=1, le=2**63 - 1)],
    ):
        return manager(request).frame(capture_id, frame_number)

    @app.post(
        f"{API_PREFIX}/captures/{{capture_id}}/reports",
        status_code=202,
        response_model=ReportReceipt,
        openapi_extra=_json_schema(ReportRequest),
    )
    async def create_report(request: Request, capture_id: str):
        data = await _json_body(request, ReportRequest)
        return await run_in_threadpool(
            manager(request).create_report, capture_id, data.format, data.attempt_id
        )

    @app.get(
        f"{API_PREFIX}/reports/{{report_id}}/download",
        response_class=Response,
        responses={
            200: {
                "model": PublicLearningReport,
                "content": {"text/markdown": {"schema": {"type": "string"}}},
            }
        },
    )
    def download(request: Request, report_id: str):
        format_, data = manager(request).report(report_id)
        suffix = "json" if format_ == "json" else "md"
        return Response(
            data,
            media_type="application/json" if format_ == "json" else "text/markdown",
            headers={"Content-Disposition": f'attachment; filename="airhandshake-report.{suffix}"'},
        )

    @app.delete(f"{API_PREFIX}/captures/{{capture_id}}", status_code=204)
    def delete(request: Request, capture_id: str):
        manager(request).delete(capture_id)
        return Response(status_code=204)

    if web_dir is not None and (web_dir / "index.html").is_file():
        app.mount("/", StaticFiles(directory=web_dir, html=True), name="workbench")
    else:

        @app.get("/", include_in_schema=False)
        def missing_build():
            return PlainTextResponse(
                "本机工作台尚未构建。请在 apps/web 运行 npm run build:local。", status_code=503
            )

    return app
