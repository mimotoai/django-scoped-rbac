"""
RFC 9457 problem details shared by the DRF and django-ninja front ends, so both
answer errors with identical bodies. It imports neither framework.
"""

from collections.abc import Mapping
from typing import Any, Literal

from scrudful._adapter import reason_phrase
from scrudful.conditional import ConditionalResult
from scrudful.entity import Entity
from scrudful.problem import PROBLEM_JSON, problem_details

from . import access
from .conf import uniform_errors_enabled

__all__ = [
    "PROBLEM_JSON",
    "PROBLEM_SCHEMA",
    "PROBLEM_CONTEXT",
    "VALIDATION_MESSAGES",
    "problem_entity",
    "problem",
    "from_access_error",
    "validation_problem",
    "drf_error_code",
    "pydantic_error_code",
    "conditional_problem",
    "uniform_errors",
]

PROBLEM_SCHEMA = "https://w3id.org/semantic-http/0.1/problem-details.schema.json"
PROBLEM_CONTEXT = "https://w3id.org/semantic-http/0.1/problem-details.context.jsonld"

#: The message for each canonical validation code (scoped-rbac's own wording).
VALIDATION_MESSAGES = {
    "required": "This field is required.",
    "null": "This field may not be null.",
    "blank": "This field may not be blank.",
    "invalid": "This value is not valid.",
    "min_length": "This value is too short.",
    "max_length": "This value is too long.",
    "min_value": "This value is too small.",
    "max_value": "This value is too large.",
}


def problem_entity() -> Entity:
    """The scrudful ``error`` entity: problem+json with its schema and context."""
    return Entity(
        schema_link_or_func=PROBLEM_SCHEMA,
        context_link_or_func=PROBLEM_CONTEXT,
        media_type=PROBLEM_JSON,
    )


def problem(
    status: int, *, code: str, detail: str | None = None, **extensions: Any
) -> dict:
    """A problem details object; ``detail`` defaults to the reason phrase."""
    title = reason_phrase(status)
    return {
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail or title,
        "code": code,
        **extensions,
    }


_ACCESS_ERROR_STATUSES = {
    access.AccessDenied: 403,
    access.ObjectNotFound: 404,
    access.ReservedContext: 400,
    access.PrimaryKeyChanged: 400,
}


def from_access_error(exc: access.AccessError) -> tuple[int, dict]:
    """The status and problem details of an :class:`~scoped_rbac.access.AccessError`."""
    status = 403
    for cls in type(exc).__mro__:
        if cls in _ACCESS_ERROR_STATUSES:
            status = _ACCESS_ERROR_STATUSES[cls]
            break
    return status, problem(status, code=exc.code, detail=exc.message)


def validation_problem(errors: Mapping[str, list[tuple[str, str | None]]]) -> dict:
    """A 400 problem with ``errors`` as ``{field path: [{code, message}]}``. Each
    error is a ``(code, message)`` pair; a ``None`` message is the code's
    :data:`VALIDATION_MESSAGES` entry."""
    return problem(
        400,
        code="invalid",
        detail="Invalid input.",
        errors={
            field: [
                {
                    "code": code,
                    "message": VALIDATION_MESSAGES[code]
                    if message is None
                    else message,
                }
                for code, message in pairs
            ]
            for field, pairs in errors.items()
        },
    )


def drf_error_code(code: str) -> str:
    """The canonical validation code of a DRF ``ErrorDetail.code``."""
    return code if code in VALIDATION_MESSAGES else "invalid"


def pydantic_error_code(error: dict) -> str:
    """The canonical validation code of a pydantic error dict."""
    kind = error.get("type", "")
    if kind == "missing":
        return "required"
    if kind.endswith("_type") and error.get("input") is None:
        return "null"
    if kind == "string_too_short":
        return "min_length"
    if kind == "string_too_long":
        return "max_length"
    if kind.startswith("greater_than"):
        return "min_value"
    if kind.startswith("less_than"):
        return "max_value"
    return "invalid"


_CONDITIONAL_CODES = {
    412: "precondition_failed",
    428: "precondition_required",
    400: "malformed_precondition",
}


def conditional_problem(request: Any, result: ConditionalResult) -> dict:
    """scrudful's ``error_body_func``: its problem details plus a ``code``."""
    body = problem_details(request, result)
    code = _CONDITIONAL_CODES.get(result.status)
    if code is not None:
        body["code"] = code
    return body


def uniform_errors(front_end: Literal["drf", "ninja"]) -> bool:
    """Whether ``front_end`` serves uniform problem-details errors
    (``SCOPED_RBAC["UNIFORM_ERRORS"]``)."""
    return uniform_errors_enabled(front_end)
