"""Standardized error taxonomy and FastAPI exception handlers."""

from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import get_logger

logger = get_logger(__name__)


class ShadowTraceError(Exception):
    """Base domain exception producing deterministic HTTP error envelopes."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "shadowtrace_error",
        status_code: int = status.HTTP_400_BAD_REQUEST,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details or {}


class AuthenticationError(ShadowTraceError):
    def __init__(self, message: str = "Authentication failed.") -> None:
        super().__init__(
            message,
            code="authentication_error",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )


class AuthorizationError(ShadowTraceError):
    def __init__(self, message: str = "Insufficient permissions.") -> None:
        super().__init__(
            message,
            code="authorization_error",
            status_code=status.HTTP_403_FORBIDDEN,
        )


class ResourceNotFoundError(ShadowTraceError):
    def __init__(self, message: str = "Requested resource was not found.") -> None:
        super().__init__(
            message,
            code="resource_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )


class ResourceConflictError(ShadowTraceError):
    def __init__(self, message: str = "Resource already exists.") -> None:
        super().__init__(
            message,
            code="resource_conflict",
            status_code=status.HTTP_409_CONFLICT,
        )


class BadRequestError(ShadowTraceError):
    def __init__(self, message: str = "Invalid request.") -> None:
        super().__init__(
            message,
            code="bad_request",
            status_code=status.HTTP_400_BAD_REQUEST,
        )


def _error_payload(
    request: Request,
    *,
    code: str,
    message: str,
    details: Any = None,
) -> dict[str, Any]:
    request_id = getattr(request.state, "request_id", None)
    return {
        "error": {
            "code": code,
            "message": message,
            "request_id": request_id,
            "details": details,
        }
    }


def register_exception_handlers(app: FastAPI) -> None:
    """Attach safe, consistent error handlers to the FastAPI application."""

    @app.exception_handler(ShadowTraceError)
    async def handle_domain_error(request: Request, exc: ShadowTraceError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(
                request,
                code=exc.code,
                message=exc.message,
                details=exc.details or None,
            ),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=_error_payload(
                request,
                code="validation_error",
                message="Request payload validation failed.",
                details=exc.errors(),
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(
                request,
                code="http_error",
                message=str(exc.detail),
            ),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled_server_error", path=str(request.url.path), error=str(exc))
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_error_payload(
                request,
                code="internal_server_error",
                message="An unexpected internal error occurred.",
            ),
        )
