"""Domain exceptions and FastAPI exception handlers for BatchGuard AI."""

import logging
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)


class BatchGuardError(Exception):
    """Base domain exception for BatchGuard AI."""

    def __init__(
        self,
        message: str,
        error_code: str = "BATCHGUARD_ERROR",
        status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.status_code = status_code


class FileValidationError(BatchGuardError):
    """Raised when an uploaded Batch file violates extension, size, or encoding rules."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message=message,
            error_code="FILE_VALIDATION_ERROR",
            status_code=status.HTTP_400_BAD_REQUEST,
        )


class SecurityPolicyError(BatchGuardError):
    """Raised when a security invariant is violated."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message=message,
            error_code="SECURITY_POLICY_ERROR",
            status_code=status.HTTP_403_FORBIDDEN,
        )


class ModelNotReadyError(BatchGuardError):
    """Raised when ML inference is requested without a synced, validated model."""

    def __init__(self, message: str = "No trained ML model is loaded.") -> None:
        super().__init__(
            message=message,
            error_code="MODEL_NOT_READY",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


def register_exception_handlers(app: FastAPI) -> None:
    """Attach domain and fallback exception handlers to the FastAPI instance."""

    @app.exception_handler(BatchGuardError)
    async def handle_batchguard_error(
        request: Request, exc: BatchGuardError
    ) -> JSONResponse:
        logger.warning(
            "Domain error [%s] on %s %s: %s",
            exc.error_code,
            request.method,
            request.url.path,
            exc.message,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error_code": exc.error_code,
                "message": exc.message,
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception(
            "Unhandled error on %s %s", request.method, request.url.path
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error_code": "INTERNAL_SERVER_ERROR",
                "message": "An unexpected internal error occurred.",
            },
        )
