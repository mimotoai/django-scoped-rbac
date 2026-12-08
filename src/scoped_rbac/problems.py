"""
RFC 9457 problem details shared by the DRF and django-ninja front ends, so both
answer errors with identical bodies. It imports neither framework.
"""

from collections.abc import Mapping, Sequence
from typing import Any, Literal

from scrudful._adapter import reason_phrase
from scrudful.conditional import ConditionalResult
from scrudful.entity import Entity
from scrudful.problem import PROBLEM_JSON, problem_details
from scrudful.utils import join_links, link_content

from . import access
from .conf import uniform_errors_enabled

__all__ = [
    "PROBLEM_JSON",
    "PROBLEM_SCHEMA",
    "PROBLEM_CONTEXT",
    "PROBLEM_LINKS",
    "VALIDATION_MESSAGES",
    "problem_entity",
    "problem",
    "error_problem",
    "reasons_member",
    "from_access_error",
    "access_error_reasons",
    "validation_problem",
    "drf_error_code",
    "pydantic_error_code",
    "conditional_problem",
    "uniform_errors",
]

PROBLEM_SCHEMA = "https://w3id.org/semantic-http/0.1/problem-details.schema.json"
PROBLEM_CONTEXT = "https://w3id.org/semantic-http/0.1/problem-details.context.jsonld"

#: The Link field value of a problem details response, as scrudful sends it.
PROBLEM_LINKS = join_links(
    link_content(PROBLEM_SCHEMA, "describedby", "application/schema+json"),
    link_content(
        PROBLEM_CONTEXT, "http://www.w3.org/ns/json-ld#context", "application/ld+json"
    ),
)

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


#: RFC 9110's reason phrases where Python's ``HTTPStatus`` table had older ones
#: before 3.13: a problem's title is the same on every interpreter.
_RFC_9110_PHRASES = {
    413: "Content Too Large",
    414: "URI Too Long",
    416: "Range Not Satisfiable",
    422: "Unprocessable Content",
}


def problem(
    status: int, *, code: str, detail: str | None = None, **extensions: Any
) -> dict:
    """A problem details object; ``detail`` defaults to the reason phrase
    (RFC 9110's)."""
    title = _RFC_9110_PHRASES.get(status) or reason_phrase(status)
    return {
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail or title,
        "code": code,
        **extensions,
    }


def error_problem(
    status: int,
    *,
    code: str | None = None,
    detail: str | None = None,
    reasons: Sequence[str] = (),
) -> dict:
    """
    The problem details of a framework error (DRF's exceptions, ninja's errors),
    worded the same in both front ends:

    - 401 ``not_authenticated``, 405 ``method_not_allowed`` and a `code` of
      ``parse_error``: the reason phrase is the ``detail``;
    - 404 ``not_found`` and 403 (`code`, else ``permission_denied``): `detail`,
      the exception's message (e.g. ``"Not found."``, ``"Invalid page."``);
    - any other status: `code` (else ``"error"``) and `detail`.

    A 401 or 403 with `reasons` (the refusal's,
    :attr:`~scoped_rbac.access.AccessError.reasons`) has them as its
    ``reasons`` member, a list; no other problem has one.
    """
    if status == 401:
        return problem(401, code="not_authenticated", **reasons_member(reasons))
    if status == 405:
        return problem(405, code="method_not_allowed")
    if code == "parse_error":
        return problem(status, code=code)
    if status == 404:
        return problem(404, code="not_found", detail=detail)
    if status == 403:
        return problem(
            403,
            code=code or "permission_denied",
            detail=detail,
            **reasons_member(reasons),
        )
    return problem(status, code=code or "error", detail=detail)


def reasons_member(reasons: Sequence[str]) -> dict:
    """``{"reasons": [...]}`` for a refusal with `reasons`, else ``{}``: the
    member a 401 or 403 body (a problem, or a front end's own body with
    uniform errors off) has only when there are reasons."""
    return {"reasons": list(reasons)} if reasons else {}


#: The answer to a body over ``DATA_UPLOAD_MAX_MEMORY_SIZE`` (Django's
#: ``RequestDataTooBig``), from both front ends: 413 Content Too Large.
REQUEST_TOO_LARGE_STATUS = 413
REQUEST_TOO_LARGE_CODE = "request_too_large"
REQUEST_TOO_LARGE_DETAIL = "Request body exceeds the configured size limit."


def request_too_large_problem() -> dict:
    """The problem details of a body over ``DATA_UPLOAD_MAX_MEMORY_SIZE``."""
    return problem(
        REQUEST_TOO_LARGE_STATUS,
        code=REQUEST_TOO_LARGE_CODE,
        detail=REQUEST_TOO_LARGE_DETAIL,
    )


_ACCESS_ERROR_STATUSES = {
    access.AccessDenied: 403,
    access.ObjectNotFound: 404,
    access.ReservedContext: 400,
    access.InvalidContext: 400,
    access.PrimaryKeyChanged: 400,
    access.ConditionalListTooLarge: 400,
}


def from_access_error(exc: access.AccessError) -> tuple[int, dict]:
    """The status and problem details of an :class:`~scoped_rbac.access.AccessError`:
    for :class:`~scoped_rbac.access.InvalidContext`, a validation problem naming
    its field (by class: an error of your own with a ``field`` answers as its
    class does). An :class:`~scoped_rbac.access.AccessDenied` answered 403
    with :attr:`~scoped_rbac.access.AccessError.reasons` has them as its
    ``reasons`` member (:func:`access_error_reasons`)."""
    if isinstance(exc, access.InvalidContext):
        return 400, validation_problem({exc.field: [(exc.code, exc.message)]})
    status = _access_error_status(exc)
    return status, problem(
        status, code=exc.code, detail=exc.message, **access_error_reasons(exc)
    )


def _access_error_status(exc: access.AccessError) -> int:
    """The status answering `exc`: its nearest class's in
    `_ACCESS_ERROR_STATUSES`, else 403."""
    for cls in type(exc).__mro__:
        if cls in _ACCESS_ERROR_STATUSES:
            return _ACCESS_ERROR_STATUSES[cls]
    return 403


def access_error_reasons(exc: access.AccessError) -> dict:
    """The ``reasons`` member of `exc`'s answer (:func:`reasons_member`): an
    ``AccessDenied``'s reasons, when it answers 403 (or 401, for the
    anonymous user, which a front end decides); no other error has one (an
    ``ObjectNotFound`` never says why), nor an ``AccessDenied`` of a class
    answering another status."""
    if isinstance(exc, access.AccessDenied) and _access_error_status(exc) == 403:
        return reasons_member(exc.reasons)
    return {}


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
    if kind.endswith("_type") and "input" in error and error["input"] is None:
        # Only a value known to be null: ninja's error dicts drop "input", and
        # a wrong-type value without it is "invalid", as DRF answers it.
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
