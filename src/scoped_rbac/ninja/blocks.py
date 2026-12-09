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
import math
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import pydantic
from asgiref.sync import async_to_sync, sync_to_async
from django.conf import settings
from django.contrib.auth import SESSION_KEY, get_user_model
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.auth.models import AnonymousUser
from django.core.exceptions import (
    ImproperlyConfigured,
    PermissionDenied,
    RequestDataTooBig,
)
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import models, router
from django.db.models import QuerySet
from django.http import Http404, HttpRequest, HttpResponse, HttpResponseNotAllowed
from django.http.request import RawPostDataException
from django.middleware.csrf import CsrfViewMiddleware
from django.urls import URLPattern, reverse
from django.utils.http import parse_header_parameters
from django.utils.translation import gettext, ngettext
from ninja import NinjaAPI
from ninja import errors as ninja_errors
from ninja.parser import Parser
from ninja.renderers import JSONRenderer
from pydantic_core import PydanticCustomError
from scrudful.ninja import add_error_links
from scrudful.utils import join_links, merge_expose_headers

from .. import access, bodies, conf, iris, problems
from ..policy import Permission
from ..rbac_contexts import SOME_CONTEXT

__all__ = [
    "resolve_user",
    "request_content",
    "request_json",
    "default_contexts_from",
    "detail_iri",
    "rbac_load",
    "authorized_list",
    "authorize_write",
    "list_check",
    "checked_list",
    "item_check",
    "auth_challenge",
    "save_checked",
    "install_error_handlers",
    "SCOPED_RBAC_ERROR",
    "field_error",
    "validation_error",
    "DRFStyleJSONRenderer",
    "RbacBodyParser",
]

_RESOLVED_USER_ATTR = "_scoped_rbac_ninja_user"


def resolve_user(request) -> None:
    """
    Set ``request.user``, the user scoped-rbac authorizes:

    - with ``SCOPED_RBAC["NINJA_USER"]`` set (a callable ``(request) -> User``,
      or its dotted path), its result (``None`` is the anonymous user);
    - else, if a ninja auth class authenticated the request, ``request.auth``
      when it is a user (an ``AbstractBaseUser``), else the anonymous user
      (an API key, say, is not a user: map it with ``NINJA_USER``);
    - else Django's (the authentication middleware's) ``request.user`` stays:
      the session's user (the anonymous user when the request has none, as
      without the middleware).

    Whichever it is, an inactive user (``is_active`` false) is the anonymous
    user, as DRF's authentication has it. When it is the session's
    authenticated user (same model and primary key, however obtained), as
    DRF's ``SessionAuthentication`` does, a request with an unsafe method must
    pass Django's CSRF check, else ``AccessDenied`` (403, ``"CSRF Failed:
    <reason>"``): ninja's views are CSRF-exempt, and a cookie alone must not
    authorize a write. Only a user that an ``HttpBearer``,
    ``HttpBasicAuth`` or ``APIKeyHeader`` authenticated (the
    auth object that succeeded, :func:`_record_authenticator`), with its own
    credential on the request, is not checked.

    The hook is called once per request: the user it gives is kept, so every
    check of the request (including the post-save re-check) sees the same user
    and the same cached policy.
    """
    resolved = getattr(request, _RESOLVED_USER_ATTR, None)
    if resolved is not None and resolved is getattr(request, "user", None):
        return
    hook = conf.ninja_user_hook()
    auth = getattr(request, "auth", None)
    session_user = getattr(request, "user", None)
    session = False
    if hook is not None:
        user = hook(request)
    elif isinstance(auth, AbstractBaseUser):
        user = auth
    elif auth is not None:
        # Authenticated as something that is not a user: nobody's grants.
        user = None
    else:
        session = True
        user = session_user
    if user is None or (user.is_authenticated and not getattr(user, "is_active", True)):
        # Nobody (no authentication middleware, a hook finding no one), or an
        # inactive user (e.g. AllowAllUsersModelBackend, an auth class or hook
        # returning one): the anonymous user, as DRF's authentication has it:
        # no grants, and no exemption from the CSRF check.
        user = AnonymousUser()
    request.user = user
    if session or (
        _is_session_user(request, user, session_user)
        and not (hook is None and _authenticated_by_header_credential(request))
    ):
        _enforce_session_csrf(request)
    if session:
        return
    setattr(request, _RESOLVED_USER_ATTR, request.user)


def _is_session_user(request, user, session_user) -> bool:
    """Whether `user` is the session's authenticated user: the same model and
    primary key as the session's (its stored user id, else the middleware's
    ``request.user``), however `user` was obtained (``request.user``,
    ``request.auser()``, read again)."""
    if not getattr(user, "is_authenticated", False):
        return False
    meta = getattr(user, "_meta", None)
    if meta is None or meta.concrete_model is not get_user_model()._meta.concrete_model:
        return False
    session = getattr(request, "session", None)
    session_pk = session.get(SESSION_KEY) if session is not None else None
    if session_pk is None:
        if session_user is None or not getattr(session_user, "is_authenticated", False):
            return False
        session_pk = session_user.pk
    return str(user.pk) == str(session_pk)


#: Set on a request to the auth object (of an operation) that authenticated it.
_AUTHENTICATOR_ATTR = "_scoped_rbac_authenticator"


def _authenticated_by_header_credential(request) -> bool:
    """Whether the auth object that authenticated `request` (recorded by
    :func:`_record_authenticator`) reads a credential a browser does not send
    on its own, and that credential is on the request: its ``Authorization``
    header with its own scheme (``HttpBearer``, ``HttpBasicAuth``) or its
    ``param_name`` header (``APIKeyHeader``). ``False`` (CSRF-checked) when
    none was recorded, when it authenticated without its credential (e.g.
    falling back to the session's user), and for an ``APIKeyQuery``: any page
    can add a query parameter to a cross-site form's action."""
    from ninja.security import APIKeyHeader, HttpBasicAuth, HttpBearer

    authenticator = getattr(request, _AUTHENTICATOR_ATTR, None)
    if isinstance(authenticator, (HttpBearer, HttpBasicAuth)):
        value = request.headers.get(authenticator.header) or ""
        scheme, _, credential = value.partition(" ")
        return scheme.lower() == authenticator.openapi_scheme and bool(
            credential.strip()
        )
    if isinstance(authenticator, APIKeyHeader):
        return bool(request.headers.get(authenticator.param_name))
    return False


def _record_authenticator(operation) -> None:
    """Make `operation` record, on the request, the auth object that
    authenticated it: ninja's ``_run_authentication`` (1.7), for this
    operation, with the success recorded, if its class runs the code this
    copy was written from (:mod:`._ninja_code`, by the digest of its source).
    An operation this is not done for records nothing, so its session users
    are CSRF-checked (fail closed)."""
    if getattr(operation, _AUTHENTICATOR_ATTR, False):
        return
    from ninja.errors import AuthenticationError
    from ninja.operation import AsyncOperation
    from ninja.utils import is_async_callable

    from ._ninja_code import is_known_run_authentication

    kind = "AsyncOperation" if isinstance(operation, AsyncOperation) else "Operation"
    if not is_known_run_authentication(type(operation)._run_authentication, kind):
        # Not the code this copy was written from: ninja's own loop stays, and
        # nothing is recorded (every session user is CSRF-checked).
        return

    def is_async(callback):
        return is_async_callable(callback) or getattr(callback, "is_async", False)

    def succeeded(request, callback, result):
        request.auth = result
        setattr(request, _AUTHENTICATOR_ATTR, callback)

    if inspect.iscoroutinefunction(operation._run_authentication):

        async def run_authentication(request):
            for callback in operation.auth_callbacks:
                try:
                    if is_async(callback):
                        pending = callback(request)
                        result = None if pending is None else await pending
                    else:
                        result = await sync_to_async(callback)(request)
                except Exception as exc:
                    return operation.api.on_exception(request, exc)
                if result:
                    succeeded(request, callback, result)
                    return None
            return operation.api.on_exception(request, AuthenticationError())

    else:

        def run_authentication(request):
            for callback in operation.auth_callbacks:
                try:
                    result = _run_sync(callback(request))
                except Exception as exc:
                    return operation.api.on_exception(request, exc)
                if result:
                    succeeded(request, callback, result)
                    return None
            return operation.api.on_exception(request, AuthenticationError())

    operation._run_authentication = run_authentication
    setattr(operation, _AUTHENTICATOR_ATTR, True)


class _CSRFCheck(CsrfViewMiddleware):
    """DRF's ``CSRFCheck``: the middleware's check, returning the reason of a
    failure instead of a response."""

    def _reject(self, request, reason):
        return reason


_CSRF_CHECKED_ATTR = "_scoped_rbac_csrf_checked"


def _enforce_session_csrf(request) -> None:
    """DRF's ``SessionAuthentication.enforce_csrf`` for an authenticated, active
    session user (the check itself skips safe methods). Not on scrudful's copy
    of an OPTIONS checking a method for ``Allow`` (:func:`access.checks_allow`):
    the OPTIONS is safe and writes nothing, and DRF checks no CSRF there."""
    if (
        not isinstance(request, HttpRequest)
        or getattr(request, _CSRF_CHECKED_ATTR, False)
        or access.checks_allow(request)
    ):
        return
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated or not user.is_active:
        return
    check = _CSRFCheck(lambda request: None)
    check.process_request(request)
    reason = check.process_view(request, None, (), {})
    if reason:
        raise access.AccessDenied(f"CSRF Failed: {reason}")
    setattr(request, _CSRF_CHECKED_ATTR, True)


def request_content(request) -> dict:
    """
    The request's body as a mapping, as DRF's ``request.data`` gives it to
    ``IsAuthorized``, so that the body authorized is the body validated:

    - a form (``application/x-www-form-urlencoded``, ``multipart/form-data``)
      or a body already read as one (``request.POST``, which makes
      ``request.body`` unavailable): the form's fields, ``request.POST``, as
      ninja's ``Form`` parameters read them, whatever its ``Content-Length``;
      a list ``Form`` field is the list of its values, even given once, and a
      field given more than once the list of every value (refused, once the
      ``Form`` parameters are read, unless it is a list field:
      :meth:`RbacBodyParser.parse_querydict`), so that each is authorized
      (:func:`default_contexts_from` checks every context of a list, each as
      the object written there; a condition reads the list);
    - ``{}`` for any other empty body, or one whose ``Content-Length`` is 0 or
      missing (e.g. chunked), whatever it holds, as DRF reads no body then (and
      as :class:`RbacBodyParser` gives a typed body parameter);
    - otherwise the body as :func:`request_json` reads it: ``HttpError(415)``
      for another media type than JSON, ``HttpError(400)`` (``parse_error``)
      for a body DRF cannot read or that ninja's parser would read otherwise
      (a byte-order mark, UTF-16 without its ``charset``, ``NaN``), never
      ``{}`` for a body that has content; a JSON value that is not an object
      is ``{}`` (no fields: a condition on them fails closed).
    """
    if getattr(request, "content_type", None) in _FORM_MEDIA_TYPES:
        # Whatever Content-Length says: ninja's Form parameters read
        # request.POST, which Django builds from the body it read (under ASGI,
        # the whole body, with or without a Content-Length).
        return _form_fields(request)
    if _content_length(request) == 0:
        return {}
    try:
        body = request.body
    except RawPostDataException:
        return _form_fields(request)
    if not body:
        return {}
    content = request_json(request)
    return content if isinstance(content, dict) else {}


_FORM_MEDIA_TYPES = ("application/x-www-form-urlencoded", "multipart/form-data")


_FORM_LIST_FIELDS_ATTR = "_scoped_rbac_form_list_fields"


def _form_fields(request) -> dict:
    """``request.POST`` as a mapping, as the ``Form`` parameters read it, so
    that each value is authorized: a list field (one ninja's ``Form``
    parameters read as a list, known once they are read,
    :meth:`RbacBodyParser.parse_querydict`) is the list of its values, even
    given once; any other field given once is its value, and given more than
    once (which a single-valued ``Form`` parameter refuses, or before the
    parameters are read) the list of every value."""
    list_fields = getattr(request, _FORM_LIST_FIELDS_ATTR, ())
    return {
        name: values[0] if len(values) == 1 and name not in list_fields else values
        for name, values in request.POST.lists()
    }


def _decoded_json(request, body: bytes) -> Any:
    """
    `body` read as DRF's ``JSONParser`` reads it, with the request's encoding
    (the ``Content-Type``'s ``charset`` when Python knows it, else
    ``DEFAULT_CHARSET``, as Django and DRF's ``Request`` take it), and refused
    when ninja's parser would read it as another value
    (:func:`scoped_rbac.bodies.decode_json`, which DRF's front end applies
    too). ``ValueError`` for a body both front ends answer with a 400
    ``parse_error``.
    """
    encoding = getattr(request, "encoding", None) or settings.DEFAULT_CHARSET
    return bodies.decode_json(body, encoding)


_PARSED_BODY_ATTR = "_scoped_rbac_json_body"
_UNPARSED = object()


def _content_length(request) -> int:
    meta = request.META
    try:
        return int(meta.get("CONTENT_LENGTH", meta.get("HTTP_CONTENT_LENGTH", 0)))
    except (TypeError, ValueError):
        return 0


def _is_json_media_type(media_type: str) -> bool:
    """Whether DRF's ``JSONParser`` (``application/json``) takes `media_type`, as
    DRF's content negotiation matches it."""
    try:
        full_type, _ = parse_header_parameters(media_type)
    except ValueError:
        return False
    main_type, _, sub_type = full_type.partition("/")
    return main_type in ("application", "*") and sub_type in ("json", "*")


def request_json(request) -> Any:
    """
    The request's JSON body, read as a DRF view whose only parser is
    ``JSONParser`` reads ``request.data``:

    - an empty body (``Content-Length`` 0) is ``{}``, whatever its type;
    - a body of another media type than ``application/json`` (a form, text,
      ``+json`` types included) is ``HttpError(415)``, an
      ``unsupported_media_type`` problem;
    - a body that does not decode with the request's charset (the
      ``Content-Type``'s, else ``DEFAULT_CHARSET``), starts with a byte-order
      mark or is not JSON (``NaN`` and ``Infinity`` are not) is
      ``HttpError(400)``, a ``parse_error`` problem;
    - else any JSON value.
    """
    parsed = getattr(request, _PARSED_BODY_ATTR, _UNPARSED)
    if parsed is not _UNPARSED:
        return parsed
    if _content_length(request) == 0:
        parsed = {}
    else:
        meta = request.META
        media_type = meta.get("CONTENT_TYPE", meta.get("HTTP_CONTENT_TYPE", ""))
        if not _is_json_media_type(media_type):
            raise ninja_errors.HttpError(
                415, f'Unsupported media type "{media_type}" in request.'
            )
        try:
            parsed = _decoded_json(request, request.body)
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


def default_contexts_from(content: Mapping) -> list | None:
    """The contexts a body writes, as ``IsAuthorized.contexts_from`` reads them
    (:func:`access.body_contexts`): its ``rbac_context`` (each value of a
    list, e.g. a list ``Form`` field, all required), or ``None`` when it has
    none. A
    ``contexts_from`` of your own follows the same contract (the contexts the
    body writes, or ``None``), e.g. for a model that writes several
    contexts."""
    return access.body_contexts(content)


def _permission(request, iri: str) -> Permission:
    return Permission(access.action_iri_for(request.method), iri)


def _reads_body(request) -> bool:
    """Whether the request-level check of `request` reads its body: a PUT's or
    a POST's, as ``IsAuthorized.has_permission`` reads ``request.data``; not
    on scrudful's copy of an OPTIONS (:func:`access.checks_allow`)."""
    return request.method in ("PUT", "POST") and not access.checks_allow(request)


def _item_request(
    request,
    iri: str,
    contexts_from: Callable[[Mapping], Sequence[str]],
    content: Mapping | None,
    post_save_checked: bool,
) -> tuple[Permission, list[str], Mapping | None, bool]:
    """
    The request-level check of an item or create request on resource type
    `iri`, as ``IsAuthorized.has_permission`` makes it: ``(permission,
    contexts, resource)`` for :func:`access.authorize_request`. A PUT or POST
    is checked in ``contexts_from(content)`` with `content` as the resource
    (its JSON object, ``{}`` for a body that is not one, so a condition fails
    closed); with `post_save_checked` (the operation saves with
    :func:`save_checked`), a PUT that writes no context in ``SOME_CONTEXT``
    without a resource, as it keeps the object's (:func:`access.request_contexts`);
    any other method in ``SOME_CONTEXT``,
    without a resource. The one implementation :func:`rbac_load` and
    :func:`item_check` share.
    """
    permission = _permission(request, iri)
    if _reads_body(request):
        content = access.contexts_body(content)
        return permission, *access.request_contexts(
            request.method,
            content,
            access.call_contexts_from(contexts_from, content, where=iri),
            put_keeps_context=post_save_checked,
        )
    return permission, [SOME_CONTEXT], None, False


#: The request attribute marking a request an ``async def`` view serves (a
#: path with an async operation, :func:`_wrap_view`): its error handlers run on
#: the event loop.
_ASYNC_VIEW_ATTR = "_scoped_rbac_async_view"


def _read_reasons_off_the_loop(request, exc: access.AccessError) -> None:
    """Compute `exc`'s reasons now, in the check that raises it, when an async
    view serves `request`: computing them evaluates the refused conditions
    again, which may query (a model's ``to_cel()``, the ``REQUEST_FIELDS``
    hook), and the error handler reading them runs on the event loop. The
    check runs in a thread (scrudful runs a sync hook through
    ``sync_to_async``, as a handler runs a sync block). On a sync view they
    stay deferred, read only when an error answer reads them."""
    if getattr(request, _ASYNC_VIEW_ATTR, False):
        exc.reasons  # noqa: B018 (computed and kept)


def _options_denials(hook: Callable[..., Any]) -> Callable[..., Any]:
    """`hook` (a ``before`` or ``load`` given to scrudful) raising, while
    scrudful checks a method for an OPTIONS's ``Allow`` (scrudful 0.10), the
    denials scrudful reads: ``PermissionDenied`` for :class:`access.AccessDenied`
    (the method is left out of ``Allow``) and ``Http404`` for
    :class:`access.ObjectNotFound` (hidden == missing: the OPTIONS's 404, or
    the method left out). scrudful checks each method on a copy of the request
    with that method, whose ``META["REQUEST_METHOD"]`` stays ``"OPTIONS"``.
    Any other request raises the ``AccessError`` family, as before (on an
    async view, with its reasons computed: :func:`_read_reasons_off_the_loop`)."""

    @functools.wraps(hook)
    def checked(request, *args, **kwargs):
        try:
            return hook(request, *args, **kwargs)
        except (access.AccessDenied, access.ObjectNotFound) as exc:
            if request.META.get("REQUEST_METHOD") != "OPTIONS":
                _read_reasons_off_the_loop(request, exc)
                raise
            if isinstance(exc, access.ObjectNotFound):
                raise Http404(exc.message) from exc
            raise PermissionDenied(exc.message) from exc

    return checked


def item_check(
    iri: str,
    *,
    contexts_from: Callable[[Mapping], Sequence[str] | None] | None = None,
    load: Callable[..., Any] | None = None,
) -> dict[str, Callable[..., None]]:
    """
    The hook of an item or create operation on resource type `iri`, as the
    keyword argument ``before`` of ``@scrudful`` / ``@scrudful_create``
    (scrudful 0.8.0), so that it answers in the DRF front end's order:

    1. ninja's authentication, and :func:`resolve_user` (its CSRF check);
    2. ``before``: the request-level check, as DRF's ``IsAuthorized``: in
       ``SOME_CONTEXT``, or for a PUT or POST in ``contexts_from(body)`` with
       the body as the resource. The body is read as DRF reads
       ``request.data`` (:func:`request_json`: 415 for another media type,
       400 ``parse_error`` for a body that is not JSON); a body that is not a
       JSON object is ``{}``. 401 for the anonymous user, else 403; a request
       it refuses uses none of a throttle's quota;
    3. ninja's throttles (429);
    4. the parameters and body, ``load`` (e.g. :func:`rbac_load`: the lookup,
       404 hidden or missing, the object check, 403), the preconditions
       (304, 412, 428) and the handler::

        @router.put("/{pk}/", response=ProjectOut)
        @scrudful(load=load_project, **item_check(IRI), **validators)
        def replace_project(request, pk: str, obj):
            ...

    For an item operation, pass its :func:`rbac_load` as `load`: the hook then
    makes the same check, with the load's ``contexts_from`` and
    ``post_save_checked`` (one source for both, so they cannot disagree). For a
    create (no load), pass the ``contexts_from`` of the model if it is not the
    default; `contexts_from` and `load` are exclusive. ``rbac_load`` and
    :func:`authorize_write` still make the check, so an operation without the
    hook is checked too, after the throttles. Its errors are the
    ``AccessError`` family, which :func:`install_error_handlers` answers.
    """
    if load is not None:
        if contexts_from is not None:
            raise TypeError("item_check: pass contexts_from or load, not both")
        contexts_from = load.contexts_from
        post_save_checked = load.post_save_checked
    else:
        post_save_checked = False
        if contexts_from is None:
            contexts_from = default_contexts_from

    def before(request, **path_params) -> None:
        resolve_user(request)
        content = None
        if _reads_body(request):
            content = request_json(request)
        permission, contexts, resource, written = _item_request(
            request, iri, contexts_from, content, post_save_checked
        )
        access.authorize_request(
            request, permission, contexts, resource, list_request=False, written=written
        )

    return {"before": _options_denials(before)}


def rbac_load(
    model: type[models.Model],
    iri: str,
    *,
    contexts_for: Callable[[models.Model], Sequence[str]] | None = None,
    contexts_from: Callable[[Mapping], Sequence[str] | None] = default_contexts_from,
    queryset: QuerySet | None = None,
    lookup: str = "pk",
    post_save_checked: bool = False,
) -> Callable[..., models.Model]:
    """
    A scrudful ``load`` callable ``(request, **params)`` for item operations on
    `model` (resource type `iri`), which :func:`access.authorized_object` checks:

    1. the request-level check, in ``SOME_CONTEXT``, or for a PUT (and POST) in
       ``contexts_from(content)`` with the JSON body as the resource, as
       ``IsAuthorized.has_permission`` does. The default is the column the body
       writes, ``rbac_context``; with a multi-context `contexts_from` (any one
       of its contexts suffices) the operation must save with
       :func:`save_checked`, the only check that sees where the object lands;
    2. the row of `queryset` (default ``model._base_manager``) whose `lookup`
       field is the `lookup` path parameter; for GET and HEAD, `queryset` is first
       narrowed by context (:func:`access.scope_queryset`), as ``RbacFilter``
       does for a detail request. Missing (or a malformed value): 404;
    3. :func:`access.check_object_access` in ``contexts_for(obj)`` (default
       :func:`access.object_contexts`, which passed is the default too). Any
       other `contexts_for` is custom: the
       lookup of step 2 is then not narrowed by the ``rbac_context`` column
       (lists filter per object with it, :func:`list_check`).

    scrudful calls it again after a 2xx PUT or PATCH, for the validators of
    what was written. When that object (this load's, with the same path
    parameters) was saved by :func:`save_checked`, a lookup or check that
    fails (the write moved the object out of `queryset`, say) returns ``None``
    instead: the write is answered without validators, as DRF's front end
    answers it, not with a 404 or 403 for a committed write. Any other load in
    the request is checked as usual.

    Without a post-save check (the default, ``post_save_checked=False``: the
    operation does not save with :func:`save_checked`), what is written is
    checked before the save: a PUT that omits ``rbac_context`` in the default
    ``""`` (its handler may write a schema default), and a PATCH that writes
    contexts (by default its ``rbac_context``) in them, after the object check
    (reserved ones 400). An operation that saves with :func:`save_checked`
    (which validates with ``exclude_unset`` and checks where the object lands,
    against the stored row) passes ``post_save_checked=True`` to answer in DRF's
    exact order: a PUT that writes no context keeps the object's, and a PATCH's
    destination is checked after the body's validation (``crud_router`` does).
    Its :func:`item_check` takes it as ``item_check(iri, load=load)``, so both
    use the same ``contexts_from`` and ``post_save_checked``.
    """

    def load(request, **params):
        resolve_user(request)
        content = _contexts_content(request) if _reads_body(request) else None
        permission, contexts, resource, written = _item_request(
            request, iri, contexts_from, content, post_save_checked
        )

        def fetch():
            rows = model._base_manager.all() if queryset is None else queryset.all()
            if request.method in ("GET", "HEAD"):
                rows = access.scope_queryset(
                    rows,
                    access.policy_for(request),
                    permission,
                    one_object=True,
                    contexts_for=contexts_for,
                )
            else:
                # Missing to every method, as to GET (scope_queryset).
                rows = access.exclude_reserved(rows)
            try:
                obj = rows.get(**{lookup: params[lookup]})
            except (
                rows.model.DoesNotExist,
                TypeError,
                ValueError,
                DjangoValidationError,
            ):
                raise access.ObjectNotFound() from None
            if access.stored_in_reserved_context(obj):
                raise access.ObjectNotFound()
            return obj

        try:
            obj = access.authorized_object(
                request,
                permission,
                fetch,
                contexts_for or access.object_contexts,
                contexts=contexts,
                resource=resource,
                written=written,
            )
            if not post_save_checked and request.method == "PATCH":
                _check_patch_destination(request, permission, contexts_from, obj)
        except access.AccessError:
            if _saved_through(request, load, params):
                return None
            raise
        _record_load(request, load, params, obj)
        return obj

    # What scrudful calls; the closure's own _record_load / _saved_through read
    # this name too, so they key on the same function.
    load = _options_denials(load)
    # Read by item_check(load=...): one source for both hooks.
    load.contexts_from = contexts_from
    load.post_save_checked = post_save_checked
    return load


def _contexts_content(request):
    """The body a ``contexts_from`` gets, as :func:`access.contexts_body` makes
    it on both front ends: :func:`request_content` (an object, or a form's
    fields), or the array of a JSON list body (which ``request_content``
    reads as ``{}``; any array, :func:`scoped_rbac.bodies.is_array`)."""
    content = request_content(request)
    parsed = getattr(request, _PARSED_BODY_ATTR, _UNPARSED)
    if not content and bodies.is_array(parsed):
        return parsed
    return content


def _check_patch_destination(request, permission, contexts_from, obj) -> None:
    """
    The destination of a PATCH that writes contexts, after the lookup and the
    object check (where DRF's post-save check of the new ``rbac_context``
    comes): the contexts ``contexts_from`` says the body writes (by default its
    ``rbac_context``), or nothing when it returns ``None`` (the PATCH writes no
    context: the object keeps its own), reserved ones refused (400), else one
    of them must allow the method, with the object as the PATCH would leave it
    as the resource; each value of a list ``rbac_context`` must allow it, each
    checked as the object written there (:func:`access.authorize_request`).
    A body that cannot be read is not checked here: nothing is written from
    it (a typed body parameter has already refused it, a handler reading it
    later refuses it).
    """
    try:
        content = _contexts_content(request)
    except ninja_errors.HttpError:
        return
    contexts = access.call_contexts_from(
        contexts_from, content, where=f"PATCH of {permission.resource_type}"
    )
    if contexts is None:
        # It writes no context: the object keeps its own; a reserved column
        # the body writes all the same is refused (no check after the save
        # may follow).
        access.check_column_not_reserved(content)
        return
    resource = {**access.cel_mapping(request, obj), **access.body_mapping(content)}
    access.authorize_request(
        request, permission, contexts, resource, list_request=False, written=True
    )


def authorized_list(
    request,
    queryset: QuerySet,
    iri: str,
    *,
    contexts_for: Callable[[models.Model], Sequence[str]] | None = None,
) -> QuerySet:
    """`queryset` filtered to what the request's user may list (the
    ``"<iri>/list"`` permission, per object), after the request-level check
    (403 without the permission anywhere): :func:`access.authorized_list`.
    A list operation makes it in its ``after_throttles`` (:func:`list_check`),
    so that it comes after the throttles and before the page parameters, as in
    DRF. On an async view its refusal's reasons are computed before it is
    raised (:func:`_read_reasons_off_the_loop`)."""
    resolve_user(request)
    try:
        return access.authorized_list(
            request,
            queryset,
            _permission(request, f"{iri}/list"),
            contexts_for=contexts_for,
        )
    except access.AccessDenied as exc:
        _read_reasons_off_the_loop(request, exc)
        raise


_LIST_ROWS_ATTR = "_scoped_rbac_list_rows"


def list_check(
    iri: str,
    queryset: QuerySet | Callable[..., QuerySet],
    *,
    contexts_for: Callable[[models.Model], Sequence[str]] | None = None,
) -> dict[str, Callable[..., None]]:
    """
    The hooks of a list operation of resource type `iri`, as the keyword
    arguments ``before`` and ``after_throttles`` of ``scrudful_list``
    (scrudful 0.8.0), so that it answers in the DRF front end's order:

    1. ninja's authentication;
    2. ``before``: the request-level check (``"<iri>/list"`` allowed in some
       context, or possibly by a condition), as DRF's ``IsAuthorized``: 401
       for the anonymous user, else 403. A request it refuses uses none of a
       throttle's quota;
    3. ninja's throttles (429);
    4. ``after_throttles``: :func:`authorized_list` of `queryset`, the
       per-object filter, whose ``CONDITIONAL_LIST_MAX_ROWS`` limit is a 400
       ``conditional_list_too_large`` (DRF's ``filter_queryset``). A throttled
       request evaluates no condition;
    5. the operation's parameters (``page`` and ``page_size``), then its
       function, which returns :func:`checked_list`, the rows
       ``after_throttles`` authorized (each request filters its rows once)::

        @router.api_operation(["GET", "HEAD"], "/", response=list[ProjectOut])
        @scrudful_list(
            href_func=href, **list_check(IRI, Project.objects.order_by("pk"))
        )
        def list_projects(request):
            return checked_list(request)

    `queryset` is a ``QuerySet`` (each request gets its own copy, ``.all()``),
    or a callable ``(request, **path_params) -> QuerySet``, given the URL's
    path parameters unvalidated (strings), as scrudful's hooks get them. An
    operation with a ``before`` of its own calls this one's from it.
    ``after_throttles`` makes the request-level check again (the request's
    policy is cached), so it never lists for a request ``before`` did not
    check. The errors are the ``AccessError`` family:
    :func:`install_error_handlers` answers them (an API without it raises
    them, as ninja does any exception it has no handler for). scrudful
    verifies its hooks against ninja 1.7.x (``ConfigError`` at startup on
    another release).
    """

    def before(request, **path_params) -> None:
        resolve_user(request)
        access.authorize_request(
            request,
            _permission(request, f"{iri}/list"),
            [SOME_CONTEXT],
            list_request=True,
            written=False,
        )

    def after_throttles(request, **path_params) -> None:
        rows = queryset(request, **path_params) if callable(queryset) else queryset
        setattr(
            request,
            _LIST_ROWS_ATTR,
            authorized_list(request, rows.all(), iri, contexts_for=contexts_for),
        )

    return {"before": _options_denials(before), "after_throttles": after_throttles}


def checked_list(request) -> QuerySet:
    """The rows the :func:`list_check` of the request's operation authorized:
    what its list operation returns. ``RuntimeError`` when its
    ``after_throttles`` did not run for the request (fail closed: nothing is
    listed unchecked)."""
    try:
        return getattr(request, _LIST_ROWS_ATTR)
    except AttributeError:
        raise RuntimeError(
            "checked_list: no list_check ran for this request; pass "
            "scrudful_list(**list_check(iri, queryset)) (its before and "
            "after_throttles)"
        ) from None


def authorize_write(
    request, iri: str, contexts: Sequence[str] | None, resource: Any = None
) -> None:
    """Raise ``AccessDenied`` unless the request's method on `iri` is allowed in
    one of `contexts`, the contexts the body writes (what a ``contexts_from``
    such as :func:`default_contexts_from` returns; ``None`` when it writes none:
    the default ``""`` for a POST or a PUT, ``SOME_CONTEXT`` for a PATCH, see
    :func:`access.request_contexts`), for `resource`: pass the raw body,
    ``request_content(request)``, as DRF's ``IsAuthorized`` does, not a validated
    payload (whose defaults would decide conditions on fields the body omits).
    On an async view (called through ``sync_to_async``) its refusal's reasons
    are computed before it is raised (:func:`_read_reasons_off_the_loop`)."""
    resolve_user(request)
    contexts, default_resource, written = access.request_contexts(
        request.method, resource, contexts, put_keeps_context=False
    )
    # Contexts the body writes are refused if reserved, whatever `resource` is
    # (a mapping, a list, a payload); the library's SOME_CONTEXT is not.
    try:
        access.authorize_request(
            request,
            _permission(request, iri),
            contexts,
            resource if written else default_resource,
            list_request=False,
            written=written,
        )
    except access.AccessDenied as exc:
        _read_reasons_off_the_loop(request, exc)
        raise


def _written_contexts(contexts_for):
    extra = access.non_default_contexts_for(contexts_for) or ()
    return lambda instance: access.written_contexts(instance, extra)


#: The request attributes recording, for :func:`rbac_load`, the objects each
#: of its loads returned (by load and path parameters) and those
#: :func:`save_checked` then saved.
_LOADED = "_scoped_rbac_loaded"
_SAVED = "_scoped_rbac_saved"


def _load_key(load, params) -> tuple:
    return (id(load), tuple(sorted((k, str(v)) for k, v in params.items())))


def _record_load(request, load, params, obj) -> None:
    loaded = getattr(request, _LOADED, None)
    if loaded is None:
        loaded = {}
        setattr(request, _LOADED, loaded)
    loaded[_load_key(load, params)] = (obj._meta.concrete_model, obj.pk)


def _record_saved(request, instances) -> None:
    saved = getattr(request, _SAVED, None)
    if saved is None:
        saved = set()
        setattr(request, _SAVED, saved)
    for instance in instances:
        if access.is_saved_instance(instance):
            saved.add((instance._meta.concrete_model, instance.pk))


def _saved_through(request, load, params) -> bool:
    """Whether this `load` with these `params` returned an object that
    :func:`save_checked` then saved in this request: scrudful loading it again
    after the write, for the validators."""
    loaded = getattr(request, _LOADED, {}).get(_load_key(load, params))
    return loaded is not None and loaded in getattr(request, _SAVED, ())


def save_checked(
    request,
    iri: str,
    *,
    instance: models.Model | None,
    save: Callable[[], Any],
    model: type[models.Model] | None = None,
    contexts_for: Callable[[models.Model], Sequence[str]] | None = None,
    written_contexts: Callable[[models.Model], Sequence[str]] | None = None,
    queryset: QuerySet | None = None,
) -> Any:
    """
    Run `save` in a transaction on the write database and check what it saved
    (:class:`access.SaveCheck`), rolling back on any failure:

    - a create (`instance` ``None``; the model is `model`, else `queryset`'s):
      an object in a reserved context is rejected first (``ReservedContext``,
      400), then, as after an update, the request's method on `iri` must be
      allowed on the created object in one of ``contexts_for(obj)`` and in its
      ``rbac_context`` column, whatever the body named (``AccessDenied``,
      :func:`access.recheck_saved`); an object without contexts (no
      ``rbac_context`` or ``rbac_contexts``) is not checked;
    - an update of `instance`: a changed primary key is rejected
      (``PrimaryKeyChanged``), then an object in a reserved context
      (``ReservedContext``, 400), then the request's method on `iri` must
      still be allowed on the saved object in ``contexts_for(obj)`` and, if
      its ``rbac_context`` changed (told from the stored row), in the new one
      (``AccessDenied``, :func:`access.recheck_saved`).

    `written_contexts` (default: the object's ``rbac_context`` and
    ``rbac_contexts``, plus ``contexts_for(obj)`` when one is given)
    are the contexts checked for being reserved. `save` saves: for a create it
    must return what it created (an instance, or a non-empty list, tuple or
    ``QuerySet`` of them; anything else, e.g. ``None`` from ``save=obj.save``,
    is rolled back with a ``TypeError``); for
    an update the saved instance, or ``None`` for `instance` itself
    (``save=obj.save``). Returns
    what the save created, or the saved object as read back (through
    `queryset` when given). An update's move of ``rbac_context`` is told from
    the stored row, so changing `instance` before the call is checked too.
    """
    resolve_user(request)
    permission = _permission(request, iri)
    check = access.SaveCheck(
        request,
        written_contexts=written_contexts or _written_contexts(contexts_for),
        recheck=lambda obj, ctx: access.recheck_saved(
            request, permission, obj, (contexts_for or access.object_contexts)(obj), ctx
        ),
        queryset=queryset,
    )
    if instance is None:
        if model is None and queryset is not None:
            model = queryset.model
        if model is None:
            raise TypeError("save_checked needs model= or queryset= for a create")
        saved = check.create(save, db=router.db_for_write(model))
        _record_saved(request, access.created_items(saved))
    else:
        db = router.db_for_write(type(instance), instance=instance)
        saved = check.update(instance, save, db=db)
        _record_saved(request, [saved])
    return saved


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
      400), except an ``AccessDenied`` of the anonymous user, which is 401
      ``not_authenticated``, as DRF answers it (``NotAuthenticated``); an object
      it may not read is a 404, as for anyone. The 403 and the 401 carry the
      refusal's ``reasons`` when it has any (``AccessDenied.reasons``);
    - ``ninja.errors.ValidationError``: 400 :func:`problems.validation_problem`,
      ``errors`` keyed by dotted field path (without the ``body`` / payload name or
      ``query`` / ``path`` prefix) with the canonical codes and wording, not
      ninja's 422;
    - a body that is not JSON: 400 ``parse_error``;
    - ``AuthenticationError``: 401 ``not_authenticated``;
    - ``HttpError``: 404 ``not_found``, 405 ``method_not_allowed``, 403
      ``permission_denied``, 415 ``unsupported_media_type``, else its status
      with code ``"error"``
      (:func:`problems.error_problem`);
    - ``Http404``: 404 ``not_found`` (``"Not found."``);
    - the 405 for a method no operation of a path serves (ninja's own, which no
      exception handler sees, or on a ``ScrudfulRouter`` path scrudful's, the
      ``HttpError(405)`` above): 405 ``method_not_allowed``, byte for byte
      DRF's, with ``Allow`` in DRF's order; as in DRF, the authentication,
      an authenticated session user's CSRF check (else 403) and the throttles
      come first. Not the HTTP Schema Resource routes, public as scrudful
      serves them;
    - Django's ``PermissionDenied`` as the ``AccessError`` it stands for
      (unless the API has a handler for it);
    - a request rewritten from an OPTIONS (its ``request.method`` differs from
      its request line's ``OPTIONS``): refused, 403 (401 for the anonymous),
      before anything else (:func:`access.refuse_rewritten_options`).

    Then :func:`scrudful.ninja.add_error_links` gives ninja's error responses the
    problem entity. Call it after registering any handler of your own for these
    classes (it replaces them), and before ``api.urls`` is read
    (``ImproperlyConfigured`` otherwise: the 405 and the routes'
    :func:`detail route marks <mark_detail_routes>` are set on the URL
    patterns).

    With uniform errors off it registers only the ``AccessError`` handler, which
    answers ninja's native ``{"detail": message}`` with the same statuses (and
    a refusal's ``reasons``, as above).

    Either way, `api`'s JSON is then sent as DRF sends it (when `api` uses
    ninja's ``JSONRenderer`` without ``json_dumps_params`` of its own): as
    ``application/json`` without ninja's ``charset`` parameter (JSON defines
    none; the ``charset=utf-8`` scrudful gives its own responses and the
    problem details is dropped too, see :func:`_without_charset`), and written
    as DRF's ``JSONRenderer`` writes it by default
    (``COMPACT_JSON``, ``UNICODE_JSON`` and ``STRICT_JSON`` on): compact, UTF-8
    text rather than ``\\u`` escapes, ``NaN`` and the infinities rejected, and
    U+2028 / U+2029 escaped.
    """
    if getattr(api, "_bound_routers_cache", None) is not None and not getattr(
        api._get_urls, _URLS_WRAPPED, False
    ):
        raise ImproperlyConfigured(
            "install_error_handlers(api) must be called before the API's routers "
            "were bound (e.g. by reading api.urls or calling get_openapi_schema())"
        )
    _install_parser(api)
    _json_as_drf(api)
    _wrap_url_patterns(api)
    _mark_throttle_answers(api)
    if not problems.uniform_errors("ninja"):
        api.add_exception_handler(
            RequestDataTooBig,
            lambda request, exc: api.create_response(
                request,
                {"detail": problems.REQUEST_TOO_LARGE_DETAIL},
                status=problems.REQUEST_TOO_LARGE_STATUS,
            ),
        )
        api.add_exception_handler(access.AccessError, _native_access_error(api))
        _answer_permission_denied(api)
        native_401 = api._lookup_exception_handler(ninja_errors.AuthenticationError())
        if native_401 is not None and not getattr(native_401, _AUTH_ATTR, False):
            api.add_exception_handler(
                ninja_errors.AuthenticationError, _with_challenge(native_401)
            )
        return

    def respond(request, status, body):
        response = api.create_response(request, body, status=status)
        response["Content-Type"] = problems.PROBLEM_JSON
        response["Link"] = problems.PROBLEM_LINKS
        if status == 401:
            _add_challenge(request, response)
        # As scrudful's error handlers (in DRF and ninja) expose the Link.
        response["Access-Control-Expose-Headers"] = merge_expose_headers(
            response.get("Access-Control-Expose-Headers"), ["Link"]
        )
        return response

    def access_error(request, exc):
        if _denies_anonymous(request, exc):
            body = problems.error_problem(401, reasons=exc.reasons)
            return respond(request, 401, body)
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
        detail = str(exc)
        if status == 400 and str(exc).startswith(_PARSE_ERROR_MESSAGE):
            code = "parse_error"
        elif isinstance(exc, ninja_errors.Throttled):
            code = "throttled"
            detail = _throttled_detail(exc.wait)
        elif status == 415:
            code = "unsupported_media_type"
        return respond(
            request, status, problems.error_problem(status, code=code, detail=detail)
        )

    def not_found(request, exc):
        detail = access.ObjectNotFound.default_message
        return respond(request, 404, problems.error_problem(404, detail=detail))

    api.add_exception_handler(access.AccessError, access_error)
    _answer_permission_denied(api)
    api.add_exception_handler(ninja_errors.ValidationError, validation_error)
    api.add_exception_handler(ninja_errors.AuthenticationError, authentication_error)
    api.add_exception_handler(ninja_errors.HttpError, http_error)
    api.add_exception_handler(Http404, not_found)
    api.add_exception_handler(
        RequestDataTooBig,
        lambda request, exc: respond(
            request,
            problems.REQUEST_TOO_LARGE_STATUS,
            problems.request_too_large_problem(),
        ),
    )
    api.validation_error_from_error_contexts = _with_field_paths(
        api.validation_error_from_error_contexts
    )
    add_error_links(api, problems.problem_entity())


def _throttled_detail(wait: float | None) -> str:
    """The detail of a 429, as DRF's ``Throttled`` words it (with the same
    messages, so the same translations): the wait is rounded up to seconds."""
    detail = gettext("Request was throttled.")
    if wait is None:
        return detail
    wait = math.ceil(wait)
    extra = ngettext(
        gettext("Expected available in {wait} second.").format(wait=wait),
        gettext("Expected available in {wait} seconds.").format(wait=wait),
        wait,
    )
    return f"{detail} {extra}"


class DRFStyleJSONRenderer(JSONRenderer):
    """ninja's ``JSONRenderer`` writing JSON as DRF's ``JSONRenderer`` does with
    its default settings: compact separators, non-ASCII characters as UTF-8
    (not ``\\u`` escapes), ``NaN`` and the infinities rejected, and U+2028 and
    U+2029 escaped (DRF escapes them for JavaScript)."""

    json_dumps_params = {
        "ensure_ascii": False,
        "allow_nan": False,
        "separators": (",", ":"),
    }

    def render(self, request, data, *, response_status):
        text = super().render(request, data, response_status=response_status)
        return text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def _json_as_drf(api: NinjaAPI) -> None:
    """Send `api`'s JSON as DRF does: written by :class:`DRFStyleJSONRenderer`
    (if `api` has ninja's own ``JSONRenderer``, not configured), and as
    ``application/json``, without the ``charset`` parameter that ninja adds (none
    is defined for JSON, RFC 8259)."""
    renderer = api.renderer
    if type(renderer) is JSONRenderer and not renderer.json_dumps_params:
        renderer = api.renderer = DRFStyleJSONRenderer()
    if getattr(renderer, "media_type", None) == "application/json":
        api.get_content_type = lambda: renderer.media_type
        # scrudful (since 0.7) writes its own responses (the HSR, 400 / 412 / 428)
        # and the error entity's Content-Type with the renderer's charset:
        # the exception handlers' answers and the URL patterns' views drop it
        # (_without_charset).
        setattr(api, _NO_CHARSET_ATTR, True)
        on_exception = api.on_exception
        if not getattr(on_exception, _NO_CHARSET_ATTR, False):

            @functools.wraps(on_exception)
            def on_exception_without_charset(request, exc):
                return _without_charset(api, on_exception(request, exc))

            setattr(on_exception_without_charset, _NO_CHARSET_ATTR, True)
            api.on_exception = on_exception_without_charset


_NO_CHARSET_ATTR = "_scoped_rbac_no_charset"


def _without_charset(api, response):
    """`response`, sent as DRF sends JSON when `api`'s is (:func:`_json_as_drf`):
    a JSON ``Content-Type`` (``application/json`` or ``+json``) whose only
    parameter is ``charset=utf-8`` loses it (JSON is UTF-8 and defines no
    charset, RFC 8259; RFC 9457's ``application/problem+json`` neither)."""
    if not getattr(api, _NO_CHARSET_ATTR, False):
        return response
    content_type = response.get("Content-Type")
    if not content_type:
        return response
    media_type, parameters = parse_header_parameters(content_type)
    if (
        bodies.is_json_media_type(media_type)
        and len(parameters) == 1
        and parameters.get("charset", "").lower() == "utf-8"
    ):
        response["Content-Type"] = media_type
    return response


def _denies_anonymous(request, exc) -> bool:
    if not isinstance(exc, access.AccessDenied):
        return False
    # A request without a user (no authentication middleware) is the anonymous
    # user's, as everywhere else (resolve_user gives it AnonymousUser).
    user = access.request_user(request)
    return user is None or not user.is_authenticated


#: The challenge of DRF's ``BasicAuthentication`` (its default realm).
BASIC_CHALLENGE = 'Basic realm="api"'
_AUTH_ATTR = "_scoped_rbac_auth"


def auth_challenge(auth) -> str | None:
    """The ``WWW-Authenticate`` challenge of a ninja auth object: its
    ``www_authenticate`` attribute (a ``str``) if it has one, else
    :data:`BASIC_CHALLENGE` for an ``HttpBasicAuth``, else none (as DRF's
    ``SessionAuthentication`` has none)."""
    from ninja.security import HttpBasicAuth

    header = getattr(auth, "www_authenticate", None)
    if isinstance(header, str):
        return header
    if isinstance(auth, HttpBasicAuth):
        return BASIC_CHALLENGE
    return None


def _add_challenge(request, response) -> None:
    """Give a 401 `response` the challenge of the first auth object of the
    operation `request` reached, as DRF answers with its first authenticator's
    ``authenticate_header``; none without one."""
    callbacks = _path_auth_callbacks(request)
    header = auth_challenge(callbacks[0]) if callbacks else None
    if header:
        response["WWW-Authenticate"] = header


def _path_auth_callbacks(request):
    """The auth objects of the operation of the request's path and method (a
    method the path does not serve, a 405: its first operation's)."""
    match = getattr(request, "resolver_match", None)
    by_method = getattr(getattr(match, "func", None), _AUTH_ATTR, None) or {}
    return by_method.get(request.method) or next(
        (found for found in by_method.values() if found), ()
    )


def _with_challenge(handler):
    """ninja's native ``AuthenticationError`` `handler`, its 401 with the
    challenge (:func:`_add_challenge`)."""

    def authentication_error(request, exc):
        response = handler(request, exc)
        if response.status_code == 401:
            _add_challenge(request, response)
        return response

    setattr(authentication_error, _AUTH_ATTR, True)
    return authentication_error


def _native_access_error(api):
    def access_error(request, exc):
        reasons = problems.access_error_reasons(exc)
        if _denies_anonymous(request, exc):
            response = api.create_response(
                request, {"detail": "Unauthorized", **reasons}, status=401
            )
            _add_challenge(request, response)
            return response
        status, _ = problems.from_access_error(exc)
        return api.create_response(
            request, {"detail": exc.message, **reasons}, status=status
        )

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
    response["Allow"] = _drf_allow(allowed)
    return response


def _drf_allow(allowed: Sequence[str]) -> str:
    """The ``Allow`` value of the methods `allowed`, in DRF's order."""
    rank = {method: index for index, method in enumerate(_DRF_METHOD_ORDER)}
    methods = sorted(
        {m.strip().upper() for m in allowed if m.strip()},
        key=lambda m: (rank.get(m, len(rank)), m),
    )
    return ", ".join(methods)


#: The relation of the HTTP Schema Resource link (Semantic HTTP 0.1).
_HSR_LINK_REL = "https://w3id.org/semantic-http/ns#http-schema-resource-document"


def _as_described(refused: HttpResponse, answered: HttpResponse) -> HttpResponse:
    """`refused` (an error answered outside any operation, before scrudful's
    405 `answered`) with what scrudful gives every response of a described
    path, as DRF's front end gives its refusal: `answered`'s HSR link, and
    ``Link`` and ``Allow`` exposed."""
    links = [
        link if link.startswith("<") else "<" + link
        for link in answered.get("Link", "").split(", <")
    ]
    hsr = [link for link in links if f'rel="{_HSR_LINK_REL}"' in link]
    if hsr:
        refused["Link"] = join_links(refused.get("Link"), *hsr)
    refused["Access-Control-Expose-Headers"] = merge_expose_headers(
        refused.get("Access-Control-Expose-Headers"), ("Link", "Allow")
    )
    return refused


_URLS_WRAPPED = "_scoped_rbac_urls"


#: Set on the response `api.on_exception` gives for ninja's ``Throttled`` (see
#: :func:`_mark_throttle_answers`).
_THROTTLE_ANSWER_ATTR = "_scoped_rbac_throttle_answer"


#: Set on the ``HttpError`` :class:`RbacBodyParser` raises (see
#: :func:`_mark_throttle_answers`).
_BODY_ERROR_ATTR = "_scoped_rbac_body_error"


class RbacBodyParser(Parser):
    """
    ninja's ``Parser``, whose ``parse_body`` (what an operation's typed body
    parameters are validated from) reads the body as :func:`request_json` does,
    so it is the body scoped-rbac authorizes (and DRF's ``request.data``):
    nothing (``{}``) when ``Content-Length`` is 0 or missing, even where the
    server read a body (ASGI, a chunked upload); 415 for another media type
    than JSON; 400 ``parse_error`` for a body DRF cannot read. A JSON body
    parameter of a multipart form (a part ninja parses as JSON) is a 415, as
    DRF's front end, which reads only JSON, answers a multipart body. Form and
    file parameters are read as by ninja's ``Parser``, but for a form field
    given more than once that a single-valued parameter reads
    (:meth:`parse_querydict`). :func:`install_error_handlers` makes it the
    API's parser.
    """

    def parse_querydict(self, data, list_fields, request):
        """
        ninja's reading of `data` (a query string, form fields or files),
        but a form field (``request.POST``) given more than once that is not
        one of `list_fields` is refused, a 400 validation error naming each
        such field (#56). ninja would read one of its values (the last),
        while every value is authorized (the list of them, which a negated
        condition, ``name != 'x'``, passes). A list field (a ``list[str]``
        ``Form`` parameter) reads every value, each of which is authorized.
        Query parameters and files are read as by ninja. The form is the one
        already read (by the ``Form`` parameter calling this): a query
        parameter's call reads none, so that a body read after it is read as
        before.
        """
        if data is _read_form(request):
            # What _form_fields reads as lists, even given once (as ninja
            # gives them to the handler), for the checks made after this.
            setattr(
                request,
                _FORM_LIST_FIELDS_ATTR,
                {*getattr(request, _FORM_LIST_FIELDS_ATTR, ()), *list_fields},
            )
            repeated = [
                name
                for name, values in data.lists()
                if len(values) > 1 and name not in list_fields
            ]
            if repeated:
                raise _repeated_form_fields(repeated)
        return super().parse_querydict(data, list_fields, request)

    def parse_body(self, request):
        try:
            if "REQUEST_METHOD" not in request.META:
                # The stand-in request ninja builds for a JSON part of a
                # multipart form (ninja.params.models._MultiPartBodyModel).
                raise ninja_errors.HttpError(
                    415, 'Unsupported media type "multipart/form-data" in request.'
                )
            return request_json(request)
        except ninja_errors.HttpError as exc:
            # ninja answers what parse_body raises with its own 400: the API's
            # on_exception answers this error instead.
            setattr(exc, _BODY_ERROR_ATTR, True)
            raise


def _read_form(request):
    """The request's form if it has been read (``request.POST`` as a
    ``WSGIRequest`` or ``ASGIRequest`` keeps it, or a plain ``HttpRequest``'s
    own), else ``None``: never read here, as reading it would read the body
    a later parameter reads (a 500 for a JSON body parameter, a multipart
    body parsed and spooled where only a query parameter is read)."""
    attributes = vars(request)
    return attributes.get("_post", attributes.get("POST"))


#: The message of a form field given more than once that one value is read of.
_REPEATED_FIELD_MESSAGE = (
    "A single value is expected; the field was given more than once."
)


def _repeated_form_fields(names) -> ninja_errors.ValidationError:
    """The 400 validation error of form fields given more than once, `names`."""
    error = ninja_errors.ValidationError(
        [
            {"type": "repeated", "loc": ("form", name), "msg": _REPEATED_FIELD_MESSAGE}
            for name in names
        ]
    )
    error.scoped_rbac_errors = [
        (name, "invalid", _REPEATED_FIELD_MESSAGE) for name in names
    ]
    return error


def _install_parser(api: NinjaAPI) -> None:
    """Make `api`'s parser :class:`RbacBodyParser`. A parser of the adopter's
    own (not ninja's ``Parser``) is refused: it could read a body otherwise than
    scoped-rbac authorizes it."""
    parser = api.parser
    if isinstance(parser, RbacBodyParser):
        return
    if type(parser) is not Parser:
        raise ImproperlyConfigured(
            f"install_error_handlers(api): the API's parser {parser!r} is not "
            "ninja's Parser; scoped-rbac sets the parser (RbacBodyParser) so "
            "that a typed body parameter reads the body it authorized. Subclass "
            "scoped_rbac.ninja.RbacBodyParser (keeping its parse_body) instead."
        )
    api.parser = RbacBodyParser()


def _mark_throttle_answers(api: NinjaAPI) -> None:
    """Mark the responses `api` answers ninja's ``Throttled`` with: the 429s of
    its throttles, to which ``Operation._check_throttles`` adds ``Retry-After``
    once the handler returned (see :func:`_with_drf_headers`). Also answer an
    error of :class:`RbacBodyParser` itself, not the 400 ninja wraps it in."""
    on_exception = api.on_exception
    if getattr(on_exception, _THROTTLE_ANSWER_ATTR, False):
        return

    @functools.wraps(on_exception)
    def on_exception_marking_throttles(request, exc):
        cause = exc.__cause__
        if isinstance(exc, ninja_errors.HttpError) and getattr(
            cause, _BODY_ERROR_ATTR, False
        ):
            exc = cause
        response = on_exception(request, exc)
        if isinstance(exc, ninja_errors.Throttled) and response is not None:
            setattr(response, _THROTTLE_ANSWER_ATTR, True)
        return response

    setattr(on_exception_marking_throttles, _THROTTLE_ANSWER_ATTR, True)
    api.on_exception = on_exception_marking_throttles


def _with_drf_headers(api, response):
    """`response` without the headers DRF does not send: the charset of its
    JSON (:func:`_without_charset`), and the ``Retry-After: 0`` ninja's
    throttles add when their wait is 0 (DRF sends ``Retry-After`` only for a
    wait it rounds up to 1 second or more). A ``Retry-After`` a handler sets
    itself is kept."""
    if (
        getattr(response, _THROTTLE_ANSWER_ATTR, False)
        and response.get("Retry-After") == "0"
    ):
        del response["Retry-After"]
    return _without_charset(api, response)


def _answer_permission_denied(api) -> None:
    """Answer Django's ``PermissionDenied`` as the ``AccessError`` it stands for
    (:func:`_options_denials` raises it, for scrudful, in place of one; it
    reaches the API when scrudful passes it on), else as an ``AccessDenied``:
    the API's 403 (401 for the anonymous), never Django's HTML 403. A handler
    the API has for it already is kept."""
    if PermissionDenied in getattr(api, "_exception_handlers", {}):
        return

    def permission_denied(request, exc):
        cause = exc.__cause__
        error = (
            cause if isinstance(cause, access.AccessError) else access.AccessDenied()
        )
        return api.on_exception(request, error)

    api.add_exception_handler(PermissionDenied, permission_denied)


def _rewritten_options(api, request):
    """The refusal of a request rewritten from an OPTIONS
    (:func:`access.refuse_rewritten_options`), as the API answers it."""
    try:
        access.refuse_rewritten_options(request)
    except access.AccessError as exc:
        return _with_drf_headers(api, api.on_exception(request, exc))
    raise AssertionError("not a rewritten OPTIONS")  # pragma: no cover


def _wrap_view(api, callback, mark):
    """`callback` (a URL pattern's view), whose ninja 405 is DRF's 405 problem
    (with uniform errors on), whose headers are DRF's (:func:`_with_drf_headers`:
    no charset on JSON, no ``Retry-After: 0``), carrying `mark` (see
    :func:`mark_detail_routes`)."""
    if getattr(callback, _URLS_WRAPPED, False):
        view = callback
    else:

        def not_allowed(request, response):
            if not problems.uniform_errors("ninja"):
                return response
            refused = _checks_before_405(
                api, request, getattr(view, _OPERATIONS_ATTR, ())
            )
            if refused is not None:
                return refused
            return _method_not_allowed(response.get("Allow", "").split(","))

        def scrudful_not_allowed(request, response):
            # scrudful (0.10) answers a method no operation of a ScrudfulRouter
            # path routes with the API's JSON 405 (its Links and the HSR link),
            # before ninja's authentication, CSRF check or throttles: DRF's
            # refusals first, then DRF's order of Allow. Only that 405: not
            # one an operation answered itself (it ran), nor the HSR route's
            # (no operation; public, no CSRF check: scrudful's contract).
            operations = getattr(view, _OPERATIONS_ATTR, ())
            if not problems.uniform_errors("ninja") or not _unrouted(
                operations, request.method
            ):
                return response
            refused = _checks_before_405(api, request, operations)
            if refused is not None:
                return _as_described(refused, response)
            response["Allow"] = _drf_allow(response.get("Allow", "").split(","))
            return response

        def as_drf(request, response):
            if isinstance(response, HttpResponseNotAllowed):
                response = not_allowed(request, response)
            elif response.status_code == 405 and response.has_header("Allow"):
                response = scrudful_not_allowed(request, response)
            return _with_drf_headers(api, response)

        if inspect.iscoroutinefunction(callback):

            @functools.wraps(callback)
            async def view(request, *args, **kwargs):
                setattr(request, _ASYNC_VIEW_ATTR, True)
                if access.checks_allow(request):
                    return await sync_to_async(_rewritten_options)(api, request)
                try:
                    response = await callback(request, *args, **kwargs)
                except RequestDataTooBig as exc:
                    # Read before ninja's handlers run (a check of scrudful's
                    # or the operation's): answered as they would.
                    return _with_drf_headers(api, api.on_exception(request, exc))
                if response.status_code != 405:
                    return _with_drf_headers(api, response)
                # The CSRF check may load the session (the ORM): not on the loop.
                return await sync_to_async(as_drf)(request, response)

        else:

            @functools.wraps(callback)
            def view(request, *args, **kwargs):
                if access.checks_allow(request):
                    return _rewritten_options(api, request)
                try:
                    response = callback(request, *args, **kwargs)
                except RequestDataTooBig as exc:
                    # Read before ninja's handlers run (a check of scrudful's
                    # or the operation's): answered as they would.
                    response = api.on_exception(request, exc)
                return as_drf(request, response)

        setattr(view, _URLS_WRAPPED, True)
    if mark is not None:
        setattr(view, DETAIL_MARK, mark)
    return view


#: The operations of a URL pattern's view, set by :func:`mark_detail_routes`.
_OPERATIONS_ATTR = "_scoped_rbac_operations"

#: The path segment scrudful reserves for its HTTP Schema Resource routes.
_HSR_SEGMENT = "_hsr"


def _unrouted(operations, method: str) -> bool:
    """Whether `operations` (a URL pattern's) are some, and none of them (but
    scrudful's OPTIONS) serves `method`: scrudful's 405."""
    served = [
        operation
        for operation in operations
        if not getattr(operation.view_func, "_scrudful_options", False)
    ]
    return bool(served) and not any(
        method.upper() in operation.methods for operation in served
    )


async def _awaited(coroutine):
    return await coroutine


def _run_sync(result):
    """`result`, awaited (from a sync thread) if it is a coroutine (an
    ``AsyncOperation``'s check)."""
    if inspect.iscoroutine(result):
        return async_to_sync(_awaited)(result)
    return result


def _checks_before_405(api, request, operations):
    """What DRF does before it answers 405 (``initial()``): authenticate (the
    first of the path's `operations`' auth, as ninja runs it for a method the
    path serves, then :func:`resolve_user` with its CSRF check), then the
    throttles; the refusal of the first that refuses, else ``None``."""
    operation = next(
        (
            op
            for op in operations
            if not getattr(op.view_func, "_scrudful_options", False)
        ),
        None,
    )
    if operation is not None and operation.auth_callbacks:
        refused = _run_sync(operation._run_authentication(request))
        if refused is not None:
            return refused
    try:
        resolve_user(request)
    except access.AccessDenied as exc:
        return api.on_exception(request, exc)
    if operation is not None and operation.throttle_objects:
        return _run_sync(operation._check_throttles(request))
    return None


#: The attribute naming the resource type IRI of a detail route: on the
#: operations' ``view_func`` (set by ``crud_router``) and, once
#: :func:`install_error_handlers` wrapped them, on the URL patterns' views.
DETAIL_MARK = "_scoped_rbac_detail_of"


def _pattern_operations(api: NinjaAPI, patterns) -> dict[int, list]:
    """id(pattern) -> the operations of the path view it serves, for `api`'s URL
    `patterns`. ninja makes one pattern per operation, router by router and path
    by path (``BoundRouter.urls_paths``), each serving its own path view; two
    routers may make the same route, so a pattern is matched to its operations
    by that order, not by its route alone (the first such pattern is the one
    Django resolves)."""
    from ninja.utils import normalize_path, replace_path_param_notation

    expected = []
    for bound_router in api._get_bound_routers():
        prefix = replace_path_param_notation(bound_router.prefix)
        for path, path_view in bound_router.path_operations.items():
            route = "/".join(
                part for part in (prefix, replace_path_param_notation(path)) if part
            )
            route = normalize_path(route).lstrip("/")
            operations = list(path_view.operations)
            expected.extend((route, operations) for _ in operations)
    found = {}
    index = 0
    for pattern in patterns:
        if not isinstance(pattern, URLPattern) or index >= len(expected):
            continue
        route, operations = expected[index]
        if str(pattern.pattern) == route:
            found[id(pattern)] = operations
            index += 1
    return found


def _detail_mark(operations) -> str | None:
    """The IRI of the :data:`DETAIL_MARK` of `operations`, if they carry one."""
    marks = {
        getattr(operation.view_func, DETAIL_MARK, None) for operation in operations
    } - {None}
    return marks.pop() if len(marks) == 1 else None


def mark_detail_routes(api: NinjaAPI, patterns) -> None:
    """Wrap the views of `patterns` (`api`'s URL patterns), marking those of
    its detail routes with their resource type IRI, and each with its own
    operations' auth objects by method (for a 401's challenge)."""
    operations_of = _pattern_operations(api, patterns)
    for pattern in patterns:
        if isinstance(pattern, URLPattern):
            operations = operations_of.get(id(pattern), ())
            if _HSR_SEGMENT in str(pattern.pattern).split("/"):
                # scrudful's HTTP Schema Resource route (the reserved segment):
                # public, answered as scrudful answers it.
                operations = ()
            pattern.callback = _wrap_view(
                api, pattern.callback, _detail_mark(operations)
            )
            setattr(pattern.callback, _OPERATIONS_ATTR, list(operations))
            for operation in operations:
                _record_authenticator(operation)
            setattr(
                pattern.callback,
                _AUTH_ATTR,
                {
                    method: list(operation.auth_callbacks)
                    for operation in operations
                    for method in operation.methods
                },
            )


def _wrap_url_patterns(api: NinjaAPI) -> None:
    """Wrap ``api._get_urls`` so that the URL patterns' views answer ninja's 405
    as DRF's 405 problem (it is an ``HttpResponseNotAllowed`` returned before
    any operation, and so any exception handler, runs) and carry the detail
    route marks."""
    get_urls = api._get_urls
    if getattr(get_urls, _URLS_WRAPPED, False):
        return

    @functools.wraps(get_urls)
    def _get_urls():
        patterns = get_urls()
        mark_detail_routes(api, patterns)
        return patterns

    setattr(_get_urls, _URLS_WRAPPED, True)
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
