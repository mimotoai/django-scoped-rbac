"""
The ninja building blocks: thin wrappers over :mod:`scoped_rbac.access` that a
``scrudful.ninja`` operation calls, in the order of checks the DRF front end
follows.

- an item operation's ``load`` is :func:`rbac_load` (request-level check, lookup,
  object check: 403 before any lookup without the method anywhere, then 404 for a
  missing or unreadable object and 403 for a readable one);
- a list handler returns :func:`authorized_list`;
- a create (or a replace) authorizes its body's contexts with
  :func:`authorize_write`, and every write saves through :func:`save_checked`;
- :func:`install_error_handlers` answers errors as RFC 9457 problem details,
  worded as the DRF front end words them.

Every block first calls :func:`resolve_user`.
"""

import functools
import inspect
import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import pydantic
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.auth.models import AnonymousUser
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import models, router
from django.db.models import QuerySet
from django.http import Http404, HttpResponse, HttpResponseNotAllowed
from django.http.request import RawPostDataException
from django.urls import URLPattern, reverse
from ninja import NinjaAPI
from ninja import errors as ninja_errors
from pydantic_core import PydanticCustomError
from scrudful.ninja import add_error_links

from .. import access, conf, iris, problems
from ..policy import Permission
from ..rbac_contexts import DEFAULT_CONTEXT

__all__ = [
    "resolve_user",
    "request_content",
    "request_json",
    "default_contexts_from",
    "detail_iri",
    "rbac_load",
    "authorized_list",
    "authorize_write",
    "save_checked",
    "install_error_handlers",
    "SCOPED_RBAC_ERROR",
    "field_error",
    "validation_error",
]

_RESOLVED_USER_ATTR = "_scoped_rbac_ninja_user"


def resolve_user(request) -> None:
    """
    Set ``request.user``, the user scoped-rbac authorizes:

    - with ``SCOPED_RBAC["NINJA_USER"]`` set (a callable ``(request) -> User``,
      or its dotted path), its result (``None`` is the anonymous user);
    - else ``request.auth`` if a ninja auth class authenticated a user
      (an ``AbstractBaseUser``);
    - else Django's (the authentication middleware's) ``request.user`` stays.

    The hook is called once per request: the user it gives is kept, so every
    check of the request (including the post-save re-check) sees the same user
    and the same cached policy.
    """
    resolved = getattr(request, _RESOLVED_USER_ATTR, None)
    if resolved is not None and resolved is getattr(request, "user", None):
        return
    hook = conf.ninja_user_hook()
    if hook is not None:
        user = hook(request)
        request.user = AnonymousUser() if user is None else user
    else:
        auth = getattr(request, "auth", None)
        if isinstance(auth, AbstractBaseUser):
            request.user = auth
        else:
            return
    setattr(request, _RESOLVED_USER_ATTR, request.user)


def request_content(request) -> dict:
    """
    The request's body as a mapping, as DRF's ``request.data`` gives it to
    ``IsAuthorized``: the JSON object of the body (the building blocks are
    JSON-first), ``{}`` when it is empty, not JSON or not a JSON object. A body
    already read as a form (``request.POST``, which makes ``request.body``
    unavailable) gives the form's fields.
    """
    try:
        body = request.body
    except RawPostDataException:
        return request.POST.dict()
    if not body:
        return {}
    try:
        content = json.loads(body)
    except ValueError:
        return {}
    return content if isinstance(content, dict) else {}


_PARSED_BODY_ATTR = "_scoped_rbac_json_body"
_UNPARSED = object()


def _reject_constant(name):
    raise ValueError(f"{name} is not JSON")


def request_json(request) -> Any:
    """
    The request's JSON body, parsed as DRF's ``JSONParser`` parses it (``NaN``
    and ``Infinity`` are not JSON): any JSON value, ``{}`` for an empty body.
    Raise ``HttpError(400)``, a ``parse_error`` problem, for a body that is not
    JSON. A body already read as a form gives the form's fields.
    """
    parsed = getattr(request, _PARSED_BODY_ATTR, _UNPARSED)
    if parsed is not _UNPARSED:
        return parsed
    try:
        body = request.body
    except RawPostDataException:
        parsed = request.POST.dict()
    else:
        if not body:
            parsed = {}
        else:
            try:
                parsed = json.loads(body, parse_constant=_reject_constant)
            except ValueError:
                raise ninja_errors.HttpError(
                    400, f"{_PARSE_ERROR_MESSAGE}: not JSON"
                ) from None
    setattr(request, _PARSED_BODY_ATTR, parsed)
    return parsed


def detail_iri(request, url_name: str, pk: Any) -> str:
    """The absolute IRI of the route `url_name` (with the keyword ``pk``) of the
    ninja API serving `request` (its URL namespace is the request's)."""
    namespace = getattr(getattr(request, "resolver_match", None), "namespace", "")
    name = f"{namespace}:{url_name}" if namespace else url_name
    return iris.absolute(request, reverse(name, kwargs={"pk": pk}))


def default_contexts_from(content: Mapping) -> list[str]:
    """The contexts a body is written to: its ``rbac_context`` (default ``""``),
    as ``IsAuthorized.contexts_from`` reads it."""
    return [content.get("rbac_context", DEFAULT_CONTEXT)]


def _permission(request, iri: str) -> Permission:
    return Permission(access.action_iri_for(request.method), iri)


def rbac_load(
    model: type[models.Model],
    iri: str,
    *,
    contexts_for: Callable[[models.Model], Sequence[str]] = access.object_contexts,
    contexts_from: Callable[[Mapping], Sequence[str]] = default_contexts_from,
    queryset: QuerySet | None = None,
    lookup: str = "pk",
) -> Callable[..., models.Model]:
    """
    A scrudful ``load`` callable ``(request, **params)`` for item operations on
    `model` (resource type `iri`), which :func:`access.authorized_object` checks:

    1. the request-level check, in ``SOME_CONTEXT``, or for a PUT (and POST) in
       ``contexts_from(content)`` with the JSON body as the resource, as
       ``IsAuthorized.has_permission`` does;
    2. the row of `queryset` (default ``model._base_manager``) whose `lookup`
       field is the `lookup` path parameter; for GET and HEAD, `queryset` is first
       narrowed by context (:func:`access.scope_queryset`), as ``RbacFilter``
       does for a detail request. Missing (or a malformed value): 404;
    3. :func:`access.check_object_access` in ``contexts_for(obj)``.

    scrudful calls it again after a 2xx PUT or PATCH: it then finds the object
    the write saved, which :func:`save_checked` allowed.
    """

    def load(request, **params):
        resolve_user(request)
        permission = _permission(request, iri)
        contexts = resource = None
        if request.method in ("PUT", "POST"):
            resource = request_content(request)
            contexts = contexts_from(resource)

        def fetch():
            rows = model._base_manager.all() if queryset is None else queryset.all()
            if request.method in ("GET", "HEAD"):
                rows = access.scope_queryset(
                    rows, access.policy_for(request), permission, one_object=True
                )
            try:
                return rows.get(**{lookup: params[lookup]})
            except (
                rows.model.DoesNotExist,
                TypeError,
                ValueError,
                DjangoValidationError,
            ):
                raise access.ObjectNotFound() from None

        return access.authorized_object(
            request,
            permission,
            fetch,
            contexts_for,
            contexts=contexts,
            resource=resource,
        )

    return load


def authorized_list(request, queryset: QuerySet, iri: str) -> QuerySet:
    """`queryset` filtered to what the request's user may list (the
    ``"<iri>/list"`` permission, per object), after the request-level check
    (403 without the permission anywhere): :func:`access.authorized_list`."""
    resolve_user(request)
    return access.authorized_list(
        request, queryset, _permission(request, f"{iri}/list")
    )


def authorize_write(
    request, iri: str, contexts: Sequence[str], resource: Any = None
) -> None:
    """Raise ``AccessDenied`` unless the request's method on `iri` is allowed in
    one of `contexts`, the contexts the body writes to (see
    :func:`default_contexts_from`), for `resource`: pass the raw body,
    ``request_content(request)``, as DRF's ``IsAuthorized`` does, not a validated
    payload (whose defaults would decide conditions on fields the body omits)."""
    resolve_user(request)
    access.authorize_request(
        request, _permission(request, iri), contexts, resource, list_request=False
    )


def _written_contexts(contexts_for):
    def written_contexts(instance):
        contexts = []
        if hasattr(instance, "rbac_context"):
            contexts.append(instance.rbac_context)
        contexts.extend(getattr(instance, "rbac_contexts", None) or ())
        if contexts_for is not access.object_contexts:
            contexts.extend(contexts_for(instance))
        return contexts

    return written_contexts


def save_checked(
    request,
    iri: str,
    *,
    instance: models.Model | None,
    save: Callable[[], Any],
    model: type[models.Model] | None = None,
    contexts_for: Callable[[models.Model], Sequence[str]] = access.object_contexts,
    written_contexts: Callable[[models.Model], Sequence[str]] | None = None,
    queryset: QuerySet | None = None,
) -> Any:
    """
    Run `save` in a transaction on the write database and check what it saved
    (:class:`access.SaveCheck`), rolling back on any failure:

    - a create (`instance` ``None``; the model is `model`, else `queryset`'s):
      an object in a reserved context is rejected (``ReservedContext``);
    - an update of `instance`: a changed primary key is rejected
      (``PrimaryKeyChanged``), the request's method on `iri` must still be
      allowed on the saved object in ``contexts_for(obj)`` and, if its
      ``rbac_context`` changed, in the new one (``AccessDenied``,
      :func:`access.recheck_saved`); then reserved contexts.

    `written_contexts` (default: the object's ``rbac_context`` and
    ``rbac_contexts``, plus ``contexts_for(obj)`` when it is not the default)
    are the contexts checked for being reserved. Returns what the save created,
    or the saved object as read back (through `queryset` when given).
    """
    resolve_user(request)
    permission = _permission(request, iri)
    check = access.SaveCheck(
        request,
        written_contexts=written_contexts or _written_contexts(contexts_for),
        recheck=lambda obj, ctx: access.recheck_saved(
            request, permission, obj, contexts_for(obj), ctx
        ),
        queryset=queryset,
    )
    if instance is None:
        if model is None and queryset is not None:
            model = queryset.model
        if model is None:
            raise TypeError("save_checked needs model= or queryset= for a create")
        return check.create(save, db=router.db_for_write(model))
    db = router.db_for_write(type(instance), instance=instance)
    return check.update(instance, save, db=db)


# Validation errors

#: The pydantic error type of scoped-rbac's own validators (:func:`field_error`):
#: it stands for the canonical ``(code, message)`` pairs in its context.
SCOPED_RBAC_ERROR = "scoped_rbac"


def field_error(*errors: tuple[str, str | None]) -> PydanticCustomError:
    """
    The pydantic error a field validator raises for one or more validation
    errors of a field, each a canonical ``(code, message)`` pair (a ``None``
    message is the code's :data:`problems.VALIDATION_MESSAGES` entry), so that
    the problem details report them as such, e.g. two errors of one field as DRF
    reports a ``CharField`` both too long and holding a NUL.
    """
    pairs = [[code, message] for code, message in errors]
    text = "; ".join(
        problems.VALIDATION_MESSAGES[code] if message is None else message
        for code, message in errors
    )
    return PydanticCustomError(
        SCOPED_RBAC_ERROR, "{message}", {"message": text, "errors": pairs}
    )


def _error_triples(path: str, error: Mapping) -> list[tuple[str, str, str | None]]:
    """The ``(path, canonical code, message or None)`` of a pydantic error."""
    if error.get("type") == SCOPED_RBAC_ERROR:
        return [
            (path, code, message)
            for code, message in (error.get("ctx") or {}).get("errors", ())
        ]
    return [(path, problems.pydantic_error_code(error), None)]


def validation_error(
    exc: pydantic.ValidationError | None = None, *, body_code: str | None = None
) -> ninja_errors.ValidationError:
    """
    The ``ninja.errors.ValidationError`` for a request body validated by the
    handler itself (as :func:`scoped_rbac.ninja.crud_router` does, after the
    authorization): the errors of `exc`, at their dotted paths, or, with
    `body_code`, one error of the whole body (path ``""``, as DRF reports a body
    that is not an object). :func:`install_error_handlers` answers it with a
    400 validation problem; ninja's own handler (``UNIFORM_ERRORS`` off) with
    its 422.
    """
    if exc is None:
        result = ninja_errors.ValidationError(
            [{"type": body_code, "loc": ("body",), "msg": "Invalid body."}]
        )
        result.scoped_rbac_errors = [("", body_code, None)]
        return result
    errors = exc.errors(include_url=False)
    result = ninja_errors.ValidationError(
        [
            {"type": e["type"], "loc": ("body", *e["loc"]), "msg": e["msg"]}
            for e in errors
        ]
    )
    result.scoped_rbac_errors = [
        triple for e in errors for triple in _error_triples(_dotted(e["loc"]), e)
    ]
    return result


# Error handlers

_PARSE_ERROR_MESSAGE = "Cannot parse request body"
_PARAMETER_SOURCES = ("query", "path", "header", "cookie", "form", "file")


def install_error_handlers(api: NinjaAPI) -> None:
    """
    Answer `api`'s errors as the DRF front end does: RFC 9457 problem details
    (``application/problem+json``, with the problem-details schema and context
    Links), while ``SCOPED_RBAC["UNIFORM_ERRORS"]`` is on for ``"ninja"``:

    - ``access.AccessError``: :func:`problems.from_access_error` (403, 404 or
      400), except a denial of the anonymous user (``AccessDenied``, or
      ``ObjectHidden``: an object it may not read), which is 401
      ``not_authenticated``, as DRF answers it (``NotAuthenticated``);
    - ``ninja.errors.ValidationError``: 400 :func:`problems.validation_problem`,
      ``errors`` keyed by dotted field path (without the ``body`` / payload name or
      ``query`` / ``path`` prefix) with the canonical codes and wording, not
      ninja's 422;
    - a body that is not JSON: 400 ``parse_error``;
    - ``AuthenticationError``: 401 ``not_authenticated``;
    - ``HttpError``: 404 ``not_found``, 405 ``method_not_allowed``, 403
      ``permission_denied``, else its status with code ``"error"``
      (:func:`problems.error_problem`);
    - ``Http404``: 404 ``not_found`` (``"Not found."``);
    - ninja's 405 for a method no operation of a path serves (which no exception
      handler sees): 405 ``method_not_allowed``, byte for byte DRF's, with
      ``Allow`` in DRF's order.

    Then :func:`scrudful.ninja.add_error_links` gives ninja's error responses the
    problem entity. Call it after registering any handler of your own for these
    classes (it replaces them), and before ``api.urls`` is read.

    With uniform errors off it registers only the ``AccessError`` handler, which
    answers ninja's native ``{"detail": message}`` with the same statuses.

    Either way, `api`'s JSON is then sent as ``application/json`` without
    ninja's ``charset`` parameter (JSON defines none), as DRF sends it.
    """
    _json_without_charset(api)
    if not problems.uniform_errors("ninja"):
        api.add_exception_handler(access.AccessError, _native_access_error(api))
        return

    def respond(request, status, body):
        response = api.create_response(request, body, status=status)
        response["Content-Type"] = problems.PROBLEM_JSON
        response["Link"] = problems.PROBLEM_LINKS
        return response

    def access_error(request, exc):
        if _denies_anonymous(request, exc):
            return respond(request, 401, problems.error_problem(401))
        return respond(request, *problems.from_access_error(exc))

    def validation_error(request, exc):
        errors = {}
        for field, code, message in _validation_errors(exc):
            errors.setdefault(field, []).append((code, message))
        return respond(request, 400, problems.validation_problem(errors))

    def authentication_error(request, exc):
        return respond(request, 401, problems.error_problem(401))

    def http_error(request, exc):
        status = exc.status_code
        code = None
        if status == 400 and str(exc).startswith(_PARSE_ERROR_MESSAGE):
            code = "parse_error"
        elif isinstance(exc, ninja_errors.Throttled):
            code = "throttled"
        return respond(
            request, status, problems.error_problem(status, code=code, detail=str(exc))
        )

    def not_found(request, exc):
        detail = access.ObjectNotFound.default_message
        return respond(request, 404, problems.error_problem(404, detail=detail))

    api.add_exception_handler(access.AccessError, access_error)
    api.add_exception_handler(ninja_errors.ValidationError, validation_error)
    api.add_exception_handler(ninja_errors.AuthenticationError, authentication_error)
    api.add_exception_handler(ninja_errors.HttpError, http_error)
    api.add_exception_handler(Http404, not_found)
    api.validation_error_from_error_contexts = _with_field_paths(
        api.validation_error_from_error_contexts
    )
    _answer_405_with_problems(api)
    add_error_links(api, problems.problem_entity())


def _json_without_charset(api: NinjaAPI) -> None:
    """Send `api`'s JSON as ``application/json``, without the ``charset``
    parameter that ninja adds (none is defined for JSON, RFC 8259), as DRF does."""
    renderer = api.renderer
    if getattr(renderer, "media_type", None) == "application/json":
        api.get_content_type = lambda: renderer.media_type


def _denies_anonymous(request, exc) -> bool:
    if not isinstance(exc, (access.AccessDenied, access.ObjectHidden)):
        return False
    # Without a user (no authentication at all) it is a 403, as DRF's denial
    # without authenticators.
    user = getattr(request, "user", None)
    return user is not None and not user.is_authenticated


def _native_access_error(api):
    def access_error(request, exc):
        if _denies_anonymous(request, exc):
            return api.create_response(request, {"detail": "Unauthorized"}, status=401)
        status, _ = problems.from_access_error(exc)
        return api.create_response(request, {"detail": exc.message}, status=status)

    return access_error


# DRF's methods, in the order its views list them in ``Allow``.
_DRF_METHOD_ORDER = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def _method_not_allowed(allowed: Sequence[str]) -> HttpResponse:
    """The 405 problem DRF's front end sends for a method not in `allowed`: the
    same body bytes (DRF's compact JSON), ``Content-Type``, ``Link``,
    ``Access-Control-Expose-Headers`` and ``Allow`` (in DRF's order)."""
    body = json.dumps(
        problems.error_problem(405), ensure_ascii=False, separators=(",", ":")
    )
    response = HttpResponse(body, status=405, content_type=problems.PROBLEM_JSON)
    response["Link"] = problems.PROBLEM_LINKS
    response["Access-Control-Expose-Headers"] = "Link"
    rank = {method: index for index, method in enumerate(_DRF_METHOD_ORDER)}
    methods = sorted(
        {m.strip().upper() for m in allowed if m.strip()},
        key=lambda m: (rank.get(m, len(rank)), m),
    )
    response["Allow"] = ", ".join(methods)
    return response


def _as_problem_405(response):
    if not isinstance(response, HttpResponseNotAllowed):
        return response
    return _method_not_allowed(response.get("Allow", "").split(","))


def _with_problem_405(callback):
    if getattr(callback, "_scoped_rbac_405", False):
        return callback
    if inspect.iscoroutinefunction(callback):

        @functools.wraps(callback)
        async def view(request, *args, **kwargs):
            return _as_problem_405(await callback(request, *args, **kwargs))

    else:

        @functools.wraps(callback)
        def view(request, *args, **kwargs):
            return _as_problem_405(callback(request, *args, **kwargs))

    view._scoped_rbac_405 = True
    return view


def _answer_405_with_problems(api: NinjaAPI) -> None:
    """Wrap the views of `api`'s URL patterns so that ninja's 405 (an
    ``HttpResponseNotAllowed`` its path views return before any operation, and
    so any exception handler, runs) is :func:`_method_not_allowed`."""
    get_urls = api._get_urls
    if getattr(get_urls, "_scoped_rbac_405", False):
        return

    @functools.wraps(get_urls)
    def _get_urls():
        patterns = get_urls()
        for pattern in patterns:
            if isinstance(pattern, URLPattern):
                pattern.callback = _with_problem_405(pattern.callback)
        return patterns

    _get_urls._scoped_rbac_405 = True
    api._get_urls = _get_urls


def _dotted(loc) -> str:
    return ".".join(str(part) for part in loc)


def _with_field_paths(validation_error_from_error_contexts):
    """
    Wrap ``NinjaAPI.validation_error_from_error_contexts`` so the
    ``ValidationError`` it builds also carries ``scoped_rbac_errors``, a
    ``(dotted field path, canonical code, message or None)`` per error (a
    :func:`field_error` may stand for several), computed from the pydantic
    errors themselves: ninja drops their ``input`` (which tells ``null`` from
    ``invalid``), and only the parameter model knows whether the body was read
    into a single payload parameter (whose name is then not part of the path).
    """
    if getattr(validation_error_from_error_contexts, "_scoped_rbac", False):
        return validation_error_from_error_contexts

    def with_field_paths(error_contexts):
        exc = validation_error_from_error_contexts(error_contexts)
        pairs = []
        for context in error_contexts:
            model = context.model
            source = getattr(model, "__ninja_param_source__", None)
            reverse = getattr(model, "__ninja_flatten_map_reverse__", {})
            single = getattr(model, "__read_from_single_attr__", None)
            for error in context.pydantic_validation_error.errors(include_url=False):
                loc = tuple(reverse.get(error["loc"], error["loc"]))
                if source == "body" and single and loc[:1] == (single,):
                    loc = loc[1:]
                pairs.extend(_error_triples(_dotted(loc), error))
        exc.scoped_rbac_errors = pairs
        return exc

    with_field_paths._scoped_rbac = True
    return with_field_paths


def _validation_errors(exc) -> list[tuple[str, str, str | None]]:
    """The ``(dotted field path, canonical code, message or None)`` of each error
    of `exc`."""
    pairs = getattr(exc, "scoped_rbac_errors", None)
    if pairs is not None:
        return pairs
    # A ValidationError raised by other code: its ``loc`` starts with the source
    # (and, for a body, the payload parameter's name).
    pairs = []
    for error in exc.errors:
        loc = list(error.get("loc", ())) if isinstance(error, dict) else []
        if loc[:1] == ["body"]:
            loc = loc[2:]
        elif loc[:1] and loc[0] in _PARAMETER_SOURCES:
            loc = loc[1:]
        if isinstance(error, dict):
            pairs.extend(_error_triples(_dotted(loc), error))
        else:
            pairs.append((_dotted(loc), "invalid", None))
    return pairs
