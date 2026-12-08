try:
    import rest_framework  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "scoped_rbac.rest needs Django REST framework: "
        "pip install 'django-scoped-rbac[drf]'"
    ) from exc

import functools
import inspect
import io
import sys

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured, RequestDataTooBig
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.db import models, router, transaction
from django.http import Http404
from django.urls import NoReverseMatch
from rest_framework.exceptions import (
    APIException,
    AuthenticationFailed,
    MethodNotAllowed,
    NotAuthenticated,
    NotFound,
    ParseError,
    PermissionDenied,
    ValidationError,
)
from rest_framework.negotiation import BaseContentNegotiation, DefaultContentNegotiation
from rest_framework.pagination import PageNumberPagination
from rest_framework.parsers import JSONParser
from rest_framework.permissions import AND, NOT, OR, AllowAny
from rest_framework.renderers import JSONRenderer
from rest_framework.request import Request, clone_request
from rest_framework.response import Response
from rest_framework.settings import api_settings
from rest_framework.views import APIView
from rest_framework.viewsets import ModelViewSet
from scrudful.rest_framework import (
    ScrudfulPagination,
    ScrudfulViewFunc,
    scrudful,
    scrudful_viewset,
)
from scrudful.rest_framework import exception_handler as scrudful_exception_handler

from . import access, bodies, conditional, problems, semantic
from .filters import AccessAPIError, RbacFilter  # noqa: F401  (re-exported)
from .models import (
    Role,
    RoleAssignment,
    UserResourceType,
    model_etag,
    model_modified_at,
)
from .permissions import (
    AccessValidationError,
    IsAuthorized,
    custom_contexts_for,
    drf_error,
    policy_for,
    view_permission,
)
from .policy import ANY
from .serializers import (
    SCOPED_RBAC_INVALID,
    RoleAssignmentSerializer,
    RoleSerializer,
    UserSerializer,
    resource_reverse,
)

# Re-exported: this was importable from here before the move to `access`.
_is_reserved_context = access.is_reserved_context
_ANY_CONTEXT = ANY


_is_json = bodies.is_json_media_type


class JSONOnlyNegotiation(BaseContentNegotiation):
    """
    Content negotiation that answers JSON whatever the request asks for, as the
    ninja front end does: it ignores ``Accept`` and the ``?format=`` override,
    never raises ``NotAcceptable`` (406), and selects the view's first JSON
    renderer (else its first renderer). A format suffix in the path
    (``roles/1.json``, DRF's own and outside the contract) still selects among
    the renderers as DRF does: one no renderer has is a 404. Parsers are
    selected as DRF's ``DefaultContentNegotiation`` selects them.

    The default of :class:`AccessControlledModelViewSet` and
    :class:`UserRbacPolicyView`; set ``content_negotiation_class`` (and
    ``renderer_classes``) on a subclass to negotiate, e.g. for DRF's browsable
    API.
    """

    def select_parser(self, request, parsers):
        return DefaultContentNegotiation().select_parser(request, parsers)

    def select_renderer(self, request, renderers, format_suffix=None):
        if format_suffix:
            renderers = DefaultContentNegotiation().filter_renderers(
                renderers, format_suffix
            )
        renderer = next(
            (r for r in renderers if _is_json(getattr(r, "media_type", None))),
            renderers[0],
        )
        return renderer, renderer.media_type


def _leaf_permissions(permission):
    """
    Yield the permissions composed into `permission` by DRF's `&`, `|` and `~`
    (`AND`, `OR`, `NOT`), or `permission` itself if it is not composed.

    The operands are read from the undocumented `op1`/`op2` attributes; if a DRF
    version lacks them, the composed permission contributes nothing.
    """
    if isinstance(permission, (AND, OR)):
        operands = (getattr(permission, "op1", None), getattr(permission, "op2", None))
    elif isinstance(permission, NOT):
        operands = (getattr(permission, "op1", None),)
    else:
        yield permission
        return
    for operand in operands:
        if operand is not None:
            yield from _leaf_permissions(operand)


def _rbac_requirement(permission) -> list:
    """
    What `permission` requires of an object as far as RBAC is concerned, as a
    list of entries that must all allow it: an `IsAuthorized` (or subclass)
    leaf (in its own ``contexts_for``), or an `access.AnyOf` of alternative
    requirements (DRF's ``|``). Both operands of ``&`` are required; an
    operand of ``|`` that is no RBAC permission (e.g. ``AllowAny``, a
    permission of your own) offers no alternative, so the list and the detail
    lookup (filtered the same way) show only what RBAC allows; ``~`` and any
    other permission require nothing.
    """
    if isinstance(permission, IsAuthorized):
        return [permission]
    operands = (getattr(permission, "op1", None), getattr(permission, "op2", None))
    if isinstance(permission, AND):
        return [entry for operand in operands for entry in _rbac_requirement(operand)]
    if isinstance(permission, OR):
        options = [
            requirement
            for requirement in map(_rbac_requirement, operands)
            if requirement
        ]
        return [access.AnyOf(options)] if options else []
    return []


def _requirement_leaves(requirement):
    for entry in requirement:
        if isinstance(entry, access.AnyOf):
            for option in entry.options:
                yield from _requirement_leaves(option)
        else:
            yield entry


def _requirement_contexts_for(requirement):
    """`requirement` with each `IsAuthorized` as its ``contexts_for``."""
    return [
        access.AnyOf(map(_requirement_contexts_for, entry.options))
        if isinstance(entry, access.AnyOf)
        else entry.contexts_for
        for entry in requirement
    ]


def _requires_is_authorized(permission) -> bool:
    """
    Whether `permission`'s object check passes only if an `IsAuthorized` (or
    subclass) in it passes: the permission itself, either operand of DRF's
    `&`, or both operands of `|`. Not under `~`, nor when another operand of
    `|` could allow the object alone (its condition then undecided).
    """
    if isinstance(permission, IsAuthorized):
        return True
    op1, op2 = getattr(permission, "op1", None), getattr(permission, "op2", None)
    if isinstance(permission, AND):
        return _requires_is_authorized(op1) or _requires_is_authorized(op2)
    if isinstance(permission, OR):
        return _requires_is_authorized(op1) and _requires_is_authorized(op2)
    return False


class RbacJSONParser(JSONParser):
    """
    DRF's ``JSONParser``, which also refuses (``ParseError``, a 400
    ``parse_error``) a body that ``json.loads`` of its bytes reads as another
    value than its declared ``charset`` does (UTF-8 declared as latin-1, say),
    as the ninja front end refuses it (:func:`scoped_rbac.bodies.check_read_alike`):
    both front ends accept the same bodies. Every other body is parsed, or
    refused, as by ``JSONParser``. :class:`AccessControlledModelViewSet` uses
    it; give your own views that read a body ``parser_classes =
    [RbacJSONParser]``.
    """

    def parse(self, stream, media_type=None, parser_context=None):
        body = stream.read()
        try:
            data = super().parse(io.BytesIO(body), media_type, parser_context)
        except RecursionError:
            # Nested deeper than the interpreter can parse: a 400, as the
            # ninja front end answers it, not a 500.
            raise ParseError(
                "JSON parse error - the body is nested too deeply"
            ) from None
        encoding = (parser_context or {}).get("encoding", settings.DEFAULT_CHARSET)
        try:
            bodies.check_read_alike(body, data, encoding)
        except ValueError as exc:
            raise ParseError(f"JSON parse error - {exc}") from None
        return data


class DefaultPageNumberPagination(PageNumberPagination):
    """DRF page-number pagination (``results``); no longer the default of
    `AccessControlledModelViewSet`, which uses `RbacPagination`."""

    page_size = 100


class RbacPagination(ScrudfulPagination):
    """
    scrudful's list envelope (``page`` from 1, ``page_size`` 100 by default and
    at most 1000). ``page`` and ``page_size`` are read as the ninja front end
    reads them (pydantic's lax ``int``: ``"2.0"`` is 2, ``"٣"`` is not an
    integer), and a 400 names each bad one, with the canonical validation
    codes: ``invalid`` (not an integer), ``min_value`` (below 1) and
    ``max_value`` (above `max_page_size`). scrudful's ``ScrudfulPagination``
    (this parsing since 0.7) does all of this: don't
    override its ``_integer`` in a subclass (the 400 would then name the first
    bad parameter only); override ``_parse_parameter`` instead.
    """


# Problem details (RFC 9457): the DRF exception handler and the viewsets' Meta.

#: The Link field value of a problem details response, as scrudful sends it.
PROBLEM_LINKS = problems.PROBLEM_LINKS

# A non-field ValidationError with one of these codes is the access core's
# ReservedContext / PrimaryKeyChanged: a plain problem with that code.
_ACCESS_VALIDATION_CODES = {
    access.ReservedContext.code,
    access.PrimaryKeyChanged.code,
}


class _UniformErrorsViewFunc(ScrudfulViewFunc):
    """A scrudful handler whose ``error`` entity and ``error_body_func`` apply only
    while ``SCOPED_RBAC["UNIFORM_ERRORS"]`` is on for ``"drf"``, read per request
    (the handlers are built when the viewset class is, before settings can be
    relied on). Off, it has neither: scrudful's own 400, 412 and 428 are its
    native ``{"detail": ...}`` bodies, with DRF's content negotiation."""

    @property
    def error(self):
        return self._error if problems.uniform_errors("drf") else None

    @error.setter
    def error(self, value):
        self._error = value

    @property
    def error_body_func(self):
        return self._error_body_func if problems.uniform_errors("drf") else None

    @error_body_func.setter
    def error_body_func(self, value):
        self._error_body_func = value


def _opt_out_of_uniform_errors(handler):
    """Make the scrudful `handler` (what :func:`scrudful` returns) answer native
    errors while uniform errors are off for DRF."""
    if isinstance(handler, ScrudfulViewFunc):
        error, error_body_func = handler.error, handler.error_body_func
        handler.__class__ = _UniformErrorsViewFunc
        handler.error, handler.error_body_func = error, error_body_func
    return handler


@functools.wraps(scrudful_exception_handler, assigned=())
def exception_handler(exc, context):
    """
    scoped-rbac's DRF ``EXCEPTION_HANDLER``::

        REST_FRAMEWORK = {"EXCEPTION_HANDLER": "scoped_rbac.rest.exception_handler"}

    It calls :func:`scrudful.rest_framework.exception_handler` (the error Links of
    scrudful views) and then, while ``SCOPED_RBAC["UNIFORM_ERRORS"]`` is on for
    ``"drf"``, rewrites the response as RFC 9457 problem details
    (``application/problem+json``, with the problem-details schema and context
    Links), the same as the ninja front end's:

    - ``ValidationError``: 400 ``validation_problem``, ``errors`` keyed by dotted
      field path (``non_field_errors`` under ``""``) with scoped-rbac's wording per
      canonical code, except scoped-rbac's own field errors (code
      ``scoped_rbac_invalid``), which keep their message. A reserved context or a
      primary key change is a plain 400 with its own ``code``;
    - ``NotAuthenticated`` / ``AuthenticationFailed``: 401 ``not_authenticated``;
    - ``PermissionDenied``: 403, ``NotFound`` / ``Http404``: 404 ``not_found``;
    - ``MethodNotAllowed``: 405 ``method_not_allowed``;
    - ``ParseError``: 400 ``parse_error``; other API errors keep their status.

    It carries scrudful's ``scrudful_error_links`` marker, so the HTTP Schema
    Resource describes the serializer's 400.
    """
    if isinstance(exc, access.AccessError):
        # Raised by the adopter's own code (e.g. a view calling
        # access.authorized_list): answered as the front ends answer it.
        exc = drf_error(exc, context.get("request"))
        if isinstance(exc, NotAuthenticated):
            # The challenge APIView.handle_exception gives DRF's own
            # NotAuthenticated, which it saw before this conversion.
            view = context.get("view")
            request = context.get("request")
            get_header = getattr(view, "get_authenticate_header", None)
            header = get_header(request) if get_header and request else None
            if header:
                exc.auth_header = header
    request = context.get("request")
    # A refusal's reasons, computed (they may query: a REQUEST_FIELDS hook, a
    # model's to_cel) before DRF's handler marks the request's transaction for
    # rollback (ATOMIC_REQUESTS), after which no query can run.
    reasons = _refusal_reasons(exc, request) if _is_refusal(exc) else ()
    response = scrudful_exception_handler(exc, context)
    if response is None:
        return response
    if not problems.uniform_errors("drf"):
        if isinstance(exc, (NotAuthenticated, AuthenticationFailed)):
            # The status stays the decided one (DRF would answer 403 without an
            # authenticator's WWW-Authenticate); the body is DRF's.
            response.status_code = 401
        if response.status_code in (401, 403) and isinstance(response.data, dict):
            response.data = {**response.data, **problems.reasons_member(reasons)}
        return response
    status_code, body = _problem_for(exc, response)
    if isinstance(exc, _REFUSALS_WITH_REASONS):
        body = {**body, **problems.reasons_member(reasons)}
    response.status_code = status_code
    response.data = body
    response.content_type = problems.PROBLEM_JSON
    if "Link" not in response:
        response["Link"] = PROBLEM_LINKS
    if isinstance(request, Request):
        _render_as_json(request, context.get("view"))
    return response


#: The refusals whose problem :func:`exception_handler` gives the refusal's
#: reasons, after :func:`_problem_for`.
_REFUSALS_WITH_REASONS = (
    NotAuthenticated,
    AuthenticationFailed,
    PermissionDenied,
    DjangoPermissionDenied,
)


def _problem_for(exc, response):
    """The status and problem details answering `exc`, without a refusal's
    reasons, which :func:`exception_handler` adds (resolved before DRF marks
    the transaction for rollback). Its two parameters and the names it uses
    are pinned downstream (scrud-django's ``AuthenticatorError`` calls it)."""
    if isinstance(exc, AccessValidationError):
        # As the ninja front end answers it: its own code and message.
        return problems.from_access_error(exc.access_error)
    if isinstance(exc, ValidationError):
        detail = exc.detail
        if (
            isinstance(detail, list)
            and len(detail) == 1
            and getattr(detail[0], "code", None) in _ACCESS_VALIDATION_CODES
        ):
            return 400, problems.problem(
                400, code=detail[0].code, detail=str(detail[0])
            )
        return 400, problems.validation_problem(_validation_errors(detail))
    # The wording of these is shared with the ninja front end.
    if isinstance(exc, (NotAuthenticated, AuthenticationFailed)):
        return 401, problems.error_problem(401)
    if isinstance(exc, MethodNotAllowed):
        return 405, problems.error_problem(405)
    if isinstance(exc, ParseError):
        return 400, problems.error_problem(400, code="parse_error")
    if isinstance(exc, (NotFound, Http404)):
        return 404, problems.error_problem(404, detail=_detail(response))
    if isinstance(exc, (PermissionDenied, DjangoPermissionDenied)):
        code = _code(exc, "permission_denied")
        return 403, problems.error_problem(403, code=code, detail=_detail(response))
    status_code = response.status_code
    return status_code, problems.problem(
        status_code, code=_code(exc, "error"), detail=_detail(response)
    )


def _is_refusal(exc) -> bool:
    """Whether `exc` is answered as a refusal, 401 or 403, which may carry
    reasons: DRF's ``NotAuthenticated``, ``AuthenticationFailed`` or
    ``PermissionDenied``, Django's ``PermissionDenied``, or another API error
    with one of those statuses."""
    return isinstance(exc, _REFUSALS_WITH_REASONS) or (
        isinstance(exc, APIException) and exc.status_code in (401, 403)
    )


def _refusal_reasons(exc, request) -> tuple[str, ...]:
    """The reasons of the refusal `exc` (a 401 or 403): its ``reasons`` when
    it has them (:func:`drf_error`'s, the post-save check's), else those an
    `IsAuthorized` check recorded on `request`
    (:func:`access.recorded_reasons`), computed now. The record is cleared
    before `AccessControlledAPIView`'s checks and after each passes (see its
    `check_permissions` for the one known limitation)."""
    reasons = getattr(exc, "reasons", None)
    if reasons is not None:
        return tuple(reasons)
    return access.recorded_reasons(request)


def _detail(response):
    data = response.data
    if isinstance(data, dict) and isinstance(data.get("detail"), str):
        return str(data["detail"])
    return None


def _code(exc, default):
    codes = exc.get_codes() if isinstance(exc, APIException) else None
    return codes if isinstance(codes, str) else default


def _validation_errors(detail):
    """`detail` (a DRF ``ValidationError.detail``) as ``{dotted path: [(code,
    message)]}`` for `problems.validation_problem`."""
    errors = {}

    def walk(node, path):
        if isinstance(node, dict):
            for key, value in node.items():
                key = str(key)
                if key == api_settings.NON_FIELD_ERRORS_KEY:
                    walk(value, path)
                else:
                    walk(value, f"{path}.{key}" if path else key)
        elif isinstance(node, list):
            for index, item in enumerate(node):
                if isinstance(item, (dict, list)):
                    walk(item, f"{path}.{index}" if path else str(index))
                else:
                    walk(item, path)
        else:
            errors.setdefault(path, []).append(_error_pair(node))

    walk(detail, "")
    return errors


def _error_pair(error):
    code = getattr(error, "code", None) or "invalid"
    if code == SCOPED_RBAC_INVALID:
        return "invalid", str(error)
    return problems.drf_error_code(code), None


def _render_as_json(request, view):
    """Render the problem as JSON whatever renderer DRF's content negotiation
    picked: with the view's first JSON renderer, else DRF's ``JSONRenderer``."""
    renderer = JSONRenderer()
    for renderer_class in getattr(view, "renderer_classes", ()):
        if _is_json(getattr(renderer_class, "media_type", None)):
            renderer = renderer_class()
            break
    request.accepted_renderer = renderer
    request.accepted_media_type = renderer.media_type


class SemanticHTTPHeaders:
    """
    Send ``Allow`` only where it means something: on an OPTIONS's 204 (not on
    an error answering an OPTIONS, e.g. a 429 or a 404) and a 405. DRF adds it to
    every response, the ninja front end does not.
    """

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        describes = request.method == "OPTIONS" and response.status_code < 400
        if not describes and response.status_code != 405:
            response.headers.pop("Allow", None)
        return response


def _detail_url(view, request, obj):
    """An object's ``href`` and ``Location``: its detail URL."""
    return view.detail_url(obj, request)


def _class_iri(cls):
    """`cls`'s resource type IRI when it can be known without a request: a class
    attribute, or a property that reads no request state. Else ``None``."""
    value = inspect.getattr_static(cls, "resource_type_iri", None)
    if isinstance(value, str):
        return value
    try:
        value = cls.__new__(cls).resource_type_iri
    except Exception:
        return None
    return value if isinstance(value, str) else None


def _list_validator(compute, item_func):
    """A ``Meta.list_etag_func`` / ``list_last_modified_func`` of an
    :class:`AccessControlledModelViewSet`: `compute`
    (:func:`conditional.list_etag` or :func:`conditional.list_last_modified`)
    of the view's :meth:`~AccessControlledModelViewSet.rbac_list_rows` with
    the item validator `item_func`; ``None`` where those are ``None``."""

    def validator(view, request, **kwargs):
        # A conditional GET's page is checked first, by scrudful (0.10.1:
        # RbacPagination's check_page; RFC 9110 §13.2.1).
        rows = view.rbac_list_rows(request)
        return None if rows is None else compute(rows, item_func)

    return validator


def _link_defaults(cls):
    """The item and ``list_`` schema/context Link options of `cls`: from
    :func:`semantic.link_options` (which records that DRF serves the IRI) when the
    IRI is known now, else computed per request from the view's IRI. An IRI with a
    ``/`` cannot name a :mod:`semantic` document: it gets no Links (set them on the
    viewset's ``Meta``)."""
    iri = _class_iri(cls)
    options = {}
    if iri is not None and "/" in iri:
        return options
    for prefix, suffix in (("", ""), ("list_", ".list")):
        if iri is not None:
            links = semantic.link_options(iri + suffix, front_end="drf")
        else:
            links = _request_links(suffix)
        options.update((prefix + name, value) for name, value in links.items())
    return options


def _request_links(suffix):
    # Request-free targets, as for semantic.link_options: scrudful also calls
    # these as func(view, None) to build the HTTP Schema Resource.
    def schema(view, request, **kwargs):
        iri = view.resource_type_iri
        return None if "/" in iri else semantic.schema_path(iri + suffix)

    def context(view, request, **kwargs):
        iri = view.resource_type_iri
        return None if "/" in iri else semantic.context_target(iri + suffix)

    return {"schema_link_or_func": schema, "context_link_or_func": context}


def _serializer_schema(serializer_class):
    from rest_framework.schemas.openapi import AutoSchema

    return AutoSchema().map_serializer(serializer_class())


@functools.cache
def _cached_serializer_schema(serializer_class):
    """DRF's generated schema of `serializer_class`, computed once (when first
    served)."""
    return semantic.cached_schema(
        functools.partial(_serializer_schema, serializer_class)
    )


def _register_generated_schema(cls):
    """Register DRF's JSON schema of `cls`'s serializer (OpenAPI's
    ``AutoSchema.map_serializer``, computed once, when first served) as the
    generated schema of its resource type IRI, when both are known now. An
    explicitly registered schema still wins."""
    iri = _class_iri(cls)
    serializer_class = getattr(cls, "serializer_class", None)
    if iri is None or "/" in iri or serializer_class is None:
        return
    semantic.register_schema(
        iri, _cached_serializer_schema(serializer_class), front_end="drf"
    )


class RequestTooLarge(APIException):
    """Django's ``RequestDataTooBig`` (a body over
    ``DATA_UPLOAD_MAX_MEMORY_SIZE``) as a DRF exception: 413, as the ninja
    front end answers it (:func:`problems.request_too_large_problem`)."""

    status_code = problems.REQUEST_TOO_LARGE_STATUS
    default_code = problems.REQUEST_TOO_LARGE_CODE
    default_detail = problems.REQUEST_TOO_LARGE_DETAIL


class AccessControlledAPIView(SemanticHTTPHeaders):
    """
    This `APIView` interface is required for non-object based views in combination with
    the `IsAuthorized` permission class.

    It must precede `APIView` (or `GenericAPIView`, `ModelViewSet`, ...) in the bases,
    as in `AccessControlledModelViewSet`, for its `get_object` and
    `check_object_permissions` overrides to apply; otherwise an object the user
    cannot read answers 403 instead of 404.
    """

    filter_backends = [RbacFilter]

    def initial(self, request, *args, **kwargs):
        """DRF's ``initial``, after refusing a request rewritten from an OPTIONS
        (:func:`access.refuse_rewritten_options`: 403, 401 for the anonymous)."""
        try:
            access.refuse_rewritten_options(request)
        except access.AccessError as exc:
            raise drf_error(exc, request) from exc
        super().initial(request, *args, **kwargs)

    def handle_exception(self, exc):
        """DRF's, answering a body over ``DATA_UPLOAD_MAX_MEMORY_SIZE`` with a
        413 (:class:`RequestTooLarge`) rather than Django's HTML 400."""
        if isinstance(exc, RequestDataTooBig):
            exc = RequestTooLarge()
        return super().handle_exception(exc)

    def resource_type_iri_for(self, request):
        """
        Return the resource_type_iri for the resource type indicated by this request.
        """

        if hasattr(self, "action") and self.action == "list":
            return self.list_type_iri
        else:
            return self.resource_type_iri

    @property
    def resource_type_iri(self):
        """
        Subclasses **MUST** override this method.
        Return the resource_type_iri for the base resource supported by this view.
        """

        raise NotImplementedError()

    @property
    def list_type_iri(self):
        """
        Return the list resource_type_iri for this view.
        """

        return f"{self.resource_type_iri}/list"

    def defers_to_object_checks(self, request):
        """
        Hook: whether `IsAuthorized` may pass this GET or HEAD request when its
        decision is undetermined (e.g. the only grant is conditional on the objects'
        fields, which the request does not have). Default ``False``.

        Return ``True`` only if every object this request can expose is checked per
        object afterwards, failing closed, **and** no response-producing work
        (validators, conditional responses such as 304 with ETag/Last-Modified,
        headers computed from the objects) runs before those checks. A subclass
        that overrides ``list``/``filter_queryset`` or adds such work before the
        checks must override this hook too.
        """
        return False

    def get_object(self):
        """
        DRF's `get_object`, except that every 404 has the same body
        (``{"detail": "Not found."}``): a missing object, one filtered out of the
        queryset and one hidden by `check_object_permissions` cannot be told apart.

        While it runs, if an entry of `get_permissions()` passes only when an
        `IsAuthorized` in it passes (an `IsAuthorized`, either operand of ``&``,
        both operands of ``|``), whose object check then decides the object's
        condition, the view is marked as looking up one object, so that
        `RbacFilter` narrows the queryset by context only: no condition is
        evaluated per row. Otherwise (e.g. ``AllowAny``, ``IsAuthorized | X``
        whose ``X`` may allow the object alone, or ``~IsAuthorized``), and
        anywhere else, including a detail action or a list whose URL has a
        keyword named like the lookup, `RbacFilter` filters per object. An
        override must call ``super().get_object()``; otherwise the lookup is
        filtered per object, which is slower but correct.

        A `get_queryset()` that calls `filter_queryset` runs inside the lookup and
        gets the context-only scope; derive data from an unfiltered queryset with
        `access.filter_authorized` instead.
        """
        previous = getattr(self, "_rbac_one_object", False)
        self._rbac_one_object = any(
            _requires_is_authorized(permission) for permission in self.get_permissions()
        )
        try:
            return super().get_object()
        except Http404:
            raise Http404 from None
        finally:
            self._rbac_one_object = previous

    def check_permissions(self, request):
        """
        DRF's permission check (``super()``, so a mixin after this class in
        the bases has its own check run), with the request's record of refusal
        reasons (:func:`access.record_reasons`) cleared before it and after it
        passes: a 403 or 401 carries the reasons an `IsAuthorized` of this
        check recorded, and a refusal raised once the checks all passed (e.g.
        by the view's own code) carries none.

        Known limitation: the record is cleared once, not before each
        permission. In ``[IsAuthorized | X, Y]``, where ``X`` overrules
        `IsAuthorized`'s refusal and ``Y`` then refuses without recording
        reasons of its own, the 403 carries `IsAuthorized`'s reasons: the
        requester's own policy's messages, never another user's. Clearing
        before each permission would need DRF's loop reimplemented, which cuts
        off the ``super()`` chain of a mixin after this class, or proxies
        around the permissions, which break ``isinstance(p, IsAuthorized)``.
        """
        access.record_reasons(request, ())
        super().check_permissions(request)
        access.record_reasons(request, ())

    def check_object_permissions(self, request, obj):
        """
        DRF's object permission check (``super()``, so a mixin after this
        class in the bases has its own check run), except that a denial of an
        object the user cannot read (see `is_readable`) is a 404, for every
        method and every user: a 403 (or, for the anonymous user, a 401
        `NotAuthenticated`) would reveal that the object exists. A readable
        object's denial stays 403 / 401. As `check_permissions` does, it
        clears the record of refusal reasons before the check and after it
        passes, with the same known limitation: in ``[IsAuthorized | X, Y]``,
        a refusal by ``Y`` without reasons of its own, after ``X`` overruled
        `IsAuthorized`, carries `IsAuthorized`'s reasons.

        First, an object stored in a context reserved once normalised (a write
        that bypassed the API stored it; the queryset excludes the plain forms)
        is missing, a 404, before any permission is asked, as in ninja.
        """
        if access.stored_in_reserved_context(obj):
            raise Http404
        try:
            access.record_reasons(request, ())
            super().check_object_permissions(request, obj)
            access.record_reasons(request, ())
        except (PermissionDenied, NotAuthenticated):
            if not self.is_readable(request, obj):
                raise Http404 from None
            raise

    def _permission_leaves(self):
        """Every permission of `get_permissions()`, those composed with DRF's
        `&`, `|` and `~` included (:func:`_leaf_permissions`)."""
        return [
            leaf
            for permission in self.get_permissions()
            for leaf in _leaf_permissions(permission)
        ]

    def rbac_requirement(self):
        """What `get_permissions()` require of an object as far as RBAC is
        concerned (:func:`_rbac_requirement` of each, all required): the one
        requirement both the list (`RbacFilter`) and the detail's visibility
        (`is_readable`) read."""
        return [
            entry
            for permission in self.get_permissions()
            for entry in _rbac_requirement(permission)
        ]

    def rbac_list_contexts_for(self):
        """The ``contexts_for`` `RbacFilter` filters by: ``None`` (the default
        contexts) unless an `IsAuthorized` of `rbac_requirement` overrides
        ``contexts_for``, then that requirement (each of its permissions in its
        own ``contexts_for``); with no requirement (e.g. only under ``~``), if
        one overrides it, any of every `IsAuthorized`'s."""
        requirement = self.rbac_requirement()
        if requirement:
            leaves = _requirement_leaves(requirement)
            if any(custom_contexts_for(leaf) is not None for leaf in leaves):
                return _requirement_contexts_for(requirement)
            return None
        leaves = self._rbac_permissions()
        if any(custom_contexts_for(leaf) is not None for leaf in leaves):
            return [access.AnyOf([leaf.contexts_for for leaf in leaves])]
        return None

    def _rbac_permissions(self):
        """The `IsAuthorized` (or subclass) leaves of `get_permissions()`."""
        return [
            leaf for leaf in self._permission_leaves() if isinstance(leaf, IsAuthorized)
        ]

    def is_readable(self, request, obj):
        """
        Whether `obj` is readable, which tells a 403 from a 404: if
        `rbac_requirement` (the one the list is filtered by) is met with
        ``http.GET``, each `IsAuthorized` in its own `contexts_for(obj)`;
        without a requirement (e.g. only under ``~``), if any `IsAuthorized`
        allows it (a leaf under `~` counts like any other, as in
        `get_post_save_permissions`). True if there is no `IsAuthorized`, so
        that a denial by other permissions stays 403.
        """

        def reads(leaf):
            return access.may_read(
                request,
                self.resource_type_iri_for(request),
                obj,
                leaf.contexts_for(obj),
            )

        def meets(entry):
            if isinstance(entry, access.AnyOf):
                return any(all(map(meets, option)) for option in entry.options)
            return reads(entry)

        requirement = self.rbac_requirement()
        if requirement:
            return all(map(meets, requirement))
        leaves = self._rbac_permissions()
        return not leaves or any(map(reads, leaves))


class AccessControlledModelViewSet(AccessControlledAPIView, ModelViewSet):
    """
    A model viewset authorized by scoped-rbac and served as Semantic HTTP 0.1
    through scrudful 0.10. Each subclass is decorated with
    :func:`scrudful.rest_framework.scrudful_viewset` when it is created, with a
    ``Meta`` built by :meth:`scrudful_meta`. Request bodies are JSON only
    (``parser_classes = [RbacJSONParser]``; set ``parser_classes`` to accept
    more).
    The ``Meta``:

    - ``object_validators``: the validators come from the object ``get_object()``
      returns, after every authorization check, so no validator, 304, 412 or 428
      reveals an object the user may not see (#14). PUT, PATCH and DELETE need a
      precondition (``If-Match`` or ``If-Unmodified-Since``; 428 otherwise);
    - ``etag_func`` / ``last_modified_func``: the model's ``etag`` /
      ``modified_at``, when the ``queryset``'s model has them (with neither, no
      validators and no preconditions);
    - ``href_func`` / ``location_func``: the object's detail URL;
    - ``error`` / ``list_error``: the problem details entity, and
      ``error_body_func`` / ``list_error_body_func``:
      :func:`scoped_rbac.problems.conditional_problem`;
    - the schema and JSON-LD context Links of the resource type IRI (the list's
      are those of ``"<iri>.list"``), from :func:`scoped_rbac.semantic.link_options`,
      which records that DRF serves them; the serializer's JSON schema
      (``AutoSchema().map_serializer``) is registered as DRF's generated schema of
      the IRI.

    A ``Meta`` on the subclass (or inherited from a subclass that declared one)
    overrides any of these; its callables are plain functions, and with
    ``object_validators`` the validator callbacks take the object. Lists use
    :class:`RbacPagination`, the scrud list envelope.

    Overrides of ``get_object``, ``perform_create`` and ``perform_update`` must
    call ``super()``.
    """

    pagination_class = RbacPagination
    #: A PUT that writes no context keeps the object's (ModelSerializer's
    #: update), checked where it lands by perform_update's post-save check: the
    #: request-level check is then a PATCH's. A view without that check (the
    #: default) checks such a PUT in "" (IsAuthorized).
    rbac_put_keeps_context = True
    # JSON bodies only, as the ninja front end: another media type is a 415,
    # and a body read otherwise by its charset than as bytes a 400.
    parser_classes = [RbacJSONParser]
    # JSON responses whatever the request asks for, as the ninja front end.
    renderer_classes = [JSONRenderer]
    content_negotiation_class = JSONOnlyNegotiation

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        declared = cls.__dict__.get("Meta")
        if declared is not None:
            cls._scoped_rbac_declared_meta = declared
        cls.Meta = cls.scrudful_meta()
        scrudful_viewset(cls)
        for handler in vars(cls).values():
            _opt_out_of_uniform_errors(handler)
        _register_generated_schema(cls)

    @classmethod
    def scrudful_meta(cls):
        """The ``Meta`` that :func:`scrudful_viewset` reads: the defaults (see the
        class docstring), updated with the declared ``Meta``."""
        options = {
            "href_func": _detail_url,
            "location_func": _detail_url,
            "error": problems.problem_entity(),
            "error_body_func": problems.conditional_problem,
            "list_error": problems.problem_entity(),
            "list_error_body_func": problems.conditional_problem,
            **_link_defaults(cls),
        }
        model = getattr(getattr(cls, "queryset", None), "model", None)
        if model is not None and hasattr(model, "etag"):
            options["etag_func"] = model_etag
        if model is not None and hasattr(model, "modified_at"):
            options["last_modified_func"] = model_modified_at
        declared = getattr(cls, "_scoped_rbac_declared_meta", None)
        if declared is not None:
            options.update(
                (name, getattr(declared, name))
                for name in dir(declared)
                if not name.startswith("_")
            )
        options.setdefault(
            "object_validators",
            options.get("etag_func") is not None
            or options.get("last_modified_func") is not None,
        )
        if not options["object_validators"]:
            # The defaults take the object: without object_validators, none.
            for name, default in (
                ("etag_func", model_etag),
                ("last_modified_func", model_modified_at),
            ):
                if options.get(name) is default:
                    del options[name]
        else:
            # The list's validators, from the item ones (#62): a list sends
            # them, and a create's preconditions are evaluated against them.
            for name, item_name, compute in (
                ("list_etag_func", "etag_func", conditional.list_etag),
                (
                    "list_last_modified_func",
                    "last_modified_func",
                    conditional.list_last_modified,
                ),
            ):
                if options.get(item_name) is not None:
                    options.setdefault(
                        name, _list_validator(compute, options[item_name])
                    )
        return type("Meta", (), options)

    def detail_url(self, obj, request=None):
        """The absolute detail URL of `obj` (relative without `request`): the
        router's ``<basename>-detail`` route, reversed as DRF does (versioning
        namespaces included)."""
        basename = getattr(self, "basename", None) or obj._meta.object_name.lower()
        field = self.lookup_field
        kwarg = self.lookup_url_kwarg or field
        return resource_reverse(
            f"{basename}-detail", kwargs={kwarg: getattr(obj, field)}, request=request
        )

    def defers_to_object_checks(self, request):
        """
        ``True`` only for ``list`` when `RbacFilter` (or a subclass) is among
        `filter_backends`: the list is filtered per object. ``False`` for every
        other action, including ``retrieve`` (its validators now follow
        ``get_object()``, but it stays a detail check, as in the ninja front end)
        and custom actions. See
        :meth:`AccessControlledAPIView.defers_to_object_checks`.
        """
        if getattr(self, "action", None) != "list":
            return False
        return any(
            isinstance(backend, type) and issubclass(backend, RbacFilter)
            for backend in self.filter_backends
        )

    def initial(self, request, *args, **kwargs):
        """
        DRF's ``initial``, then, for a POST carrying ``If-Match``,
        ``If-None-Match`` or ``If-Unmodified-Since``, a transaction on the
        model's write database (``router.db_for_write(get_queryset().model)``,
        as the save's), held until ``dispatch`` ends (#62): the collection lock
        its list validators take (:meth:`rbac_list_rows`) then lasts until the
        create commits, so two creates carrying the same ``If-Match`` can't both
        succeed. The authentication and checks run before it, outside it.
        """
        super().initial(request, *args, **kwargs)
        if request.method == "POST" and conditional.has_create_preconditions(
            request.headers
        ):
            db = router.db_for_write(self.get_queryset().model)
            atomic = transaction.atomic(using=db)
            atomic.__enter__()
            self._rbac_conditional_db, self._rbac_atomic = db, atomic

    def dispatch(self, request, *args, **kwargs):
        """DRF's ``dispatch``, ending the transaction :meth:`initial` opened for
        a conditional create (committed, or rolled back by an exception DRF
        lets through; one it answers was rolled back by its own savepoint)."""
        try:
            return super().dispatch(request, *args, **kwargs)
        finally:
            atomic = self.__dict__.pop("_rbac_atomic", None)
            if atomic is not None:
                atomic.__exit__(*sys.exc_info())

    def rbac_list_rows(self, request):
        """
        The rows the list shows the requester, every page
        (``filter_queryset(get_queryset())``): what ``list`` pages through and
        what the list validators are computed from (#62). Computed once per
        request. For a POST, the create's collection: the rows a GET of the list
        shows, read on the write database after locking the collection, or
        ``None`` when its preconditions need no validator (``*``, a malformed
        header: no row is read, no lock taken).
        """
        if "_rbac_list_rows" in self.__dict__:
            return self._rbac_list_rows
        if request.method == "POST":
            rows = self._rbac_create_collection(request)
        else:
            rows = self.filter_queryset(self.get_queryset())
        self._rbac_list_rows = rows
        return rows

    def _rbac_create_collection(self, request):
        if not conditional.list_validators_needed(request.headers):
            return None
        model = self.get_queryset().model
        # initial()'s transaction's database (lock_collection refuses to run
        # outside a transaction there).
        db = self.__dict__.get("_rbac_conditional_db") or router.db_for_write(model)
        conditional.lock_collection(model, db)
        # As a GET of the list: its filters read the method and the action.
        saved = self.request, getattr(self, "action", None)
        self.request, self.action = clone_request(self.request, "GET"), "list"
        try:
            return self.filter_queryset(self.get_queryset().using(db))
        finally:
            self.request, self.action = saved

    def list(self, request, *args, **kwargs):
        """DRF's ``list`` of :meth:`rbac_list_rows` (filtered once per request,
        for the validators and the page)."""
        queryset = self.rbac_list_rows(request)
        page = self.paginate_queryset(queryset)
        if page is not None:
            serializer = self.get_serializer(page, many=True)
            return self.get_paginated_response(serializer.data)
        serializer = self.get_serializer(queryset, many=True)
        return Response(serializer.data)

    def get_success_headers(self, data=None, *args, **kwargs):
        """
        The ``Location`` of the object the create saved (which `perform_create`
        records), whatever `data` is: DRF's ``CreateModelMixin.create`` passes
        the response data (an earlier version of this class, the instance).
        Without one saved object (e.g. ``many=True``), DRF's (the ``url`` of
        `data`, if any). A detail route that does not exist (``NoReverseMatch``)
        gives no ``Location``; any other error is raised.
        """
        created = getattr(self, "_rbac_created", None)
        if not isinstance(created, models.Model):
            return super().get_success_headers(data)
        try:
            return {"Location": self.detail_url(created, self.request)}
        except NoReverseMatch:
            return {}

    def perform_create(self, serializer, **save_kwargs):
        """
        Call `serializer.save(**save_kwargs)` in a transaction on the model's write
        database and reject the new object, rolled back, if it is in a reserved
        context (400) or, as after an update, `check_post_save_permissions`
        denies it (403: the method must be allowed in one of the contexts it
        ends up in). An object without contexts (e.g. a ``User``) is not
        checked. With `many=True`, each created object in the result (a
        list, tuple or QuerySet) is checked. A serializer whose ``save()``
        returns anything else (no saved instance, an empty result, another
        type) raises ``TypeError``, rolled back: what it saved cannot be
        checked.

        Subclasses overriding this **MUST** call `super()`, passing any extra save
        arguments as `save_kwargs` (e.g. `owner=self.request.user`). Requires a
        transactional database backend, and `router.db_for_write` must not depend
        on mutable instance fields such as `rbac_context` (#42).
        """
        db = router.db_for_write(self.model_for(serializer))
        # A reserved context is rejected by `check_not_reserved_context` (the
        # `check_reserved` hook), which raises the ValidationError itself.
        try:
            self._rbac_created = self._save_check().create(
                lambda: self._save(serializer, save_kwargs), db=db
            )
        except access.AccessError as exc:
            raise drf_error(exc) from exc
        # Answer with what was checked: the object(s) read back through
        # get_queryset(), annotations included (as ninja's save_checked does).
        serializer.instance = self._rbac_created

    def perform_update(self, serializer, **save_kwargs):
        """
        Call `serializer.save(**save_kwargs)` in a transaction on the object's write
        database, then check the persisted object: a changed primary key or a
        reserved context is rejected (400) and `check_post_save_permissions` must
        allow it (403); either rolls the save back.

        Only single-object updates are supported: with `many=True` this raises
        `ImproperlyConfigured` before saving. Subclasses overriding this **MUST**
        call `super()`, passing any extra save arguments as `save_kwargs`. Requires
        a transactional database backend, and `router.db_for_write` must not depend
        on mutable instance fields such as `rbac_context` (#42). Relation-based
        `rbac_contexts` must query `self._state.db` (e.g.
        `self.tags.using(self._state.db)`), not the read router. The pre-save
        `get_object()` check runs outside the transaction, so a concurrent change
        before the save can be overwritten (#43).
        """
        instance = serializer.instance
        if not isinstance(instance, models.Model):
            raise ImproperlyConfigured(
                "Bulk updates (many=True) are not supported by "
                f"{AccessControlledModelViewSet.__name__}: they bypass the pre-save "
                "get_object() permission check, so the subclass must authorize them "
                "itself and not call perform_update."
            )
        model = type(instance)
        db = router.db_for_write(model, instance=instance)
        try:
            persisted = self._save_check().update(
                instance, lambda: self._save(serializer, save_kwargs), db=db
            )
        except access.AccessError as exc:
            raise drf_error(exc) from exc
        # Answer with the object as read back through get_queryset(), whose
        # annotations reflect the update (as ninja's save_checked does).
        serializer.instance = persisted

    @staticmethod
    def _save(serializer, save_kwargs):
        serializer.save(**save_kwargs)
        return serializer.instance

    def _save_check(self):
        return access.SaveCheck(
            self.request,
            written_contexts=self._written_contexts,
            recheck=lambda obj, ctx: self.check_post_save_permissions(
                self.request, obj, new_rbac_context=ctx
            ),
            persisted=self._persisted_instance,
            check_reserved=self.check_not_reserved_context,
        )

    def model_for(self, serializer):
        """
        The model `serializer` saves: its `Meta.model` (what a `ModelSerializer`
        creates; for `many=True`, the child's), else the queryset's model.
        """
        meta = getattr(getattr(serializer, "child", serializer), "Meta", None)
        return getattr(meta, "model", None) or self.get_queryset().model

    def get_post_save_permissions(self):
        """
        The permissions `check_post_save_permissions` applies to the saved object:
        by default every `IsAuthorized` (or subclass) in `get_permissions()`,
        including those nested in DRF's `&`, `|` and `~`. Other (application)
        permissions are not re-run against the new state.
        """
        return self._rbac_permissions()

    def check_post_save_permissions(self, request, obj, new_rbac_context=None):
        """
        Deny (403) unless **every** post-save permission's `has_object_permission`
        allows the saved `obj`. Composition is ignored, so with `X | IsAuthorized`
        the destination still needs RBAC permission even when X allowed the
        request. Does nothing if there are no post-save permissions.

        `new_rbac_context` is the new value of an `rbac_context` that the update
        changed. Each permission's `has_context_permission`, where defined, must
        then also allow the request in that context, whatever `contexts_for`
        reports (e.g. `rbac_contexts` or an override), because `RbacFilter` lists
        objects by `rbac_context`.

        The DRF exception of a refusal carries its ``reasons``
        (:meth:`_deny_saved`).
        """
        for permission in self.get_post_save_permissions():
            if not permission.has_object_permission(request, self, obj):
                self._deny_saved(request, permission, obj, None)
            elif new_rbac_context is not None:
                has_context_permission = getattr(
                    permission, "has_context_permission", None
                )
                if has_context_permission is not None and not has_context_permission(
                    request, self, obj, new_rbac_context
                ):
                    self._deny_saved(request, permission, obj, new_rbac_context)

    def _deny_saved(self, request, permission, obj, new_rbac_context):
        """Deny (`permission_denied`) the saved `obj`, refused by `permission`
        in `new_rbac_context`, or (``None``) in its ``contexts_for(obj)``. The
        refusal's ``reasons`` are on the exception: an `IsAuthorized`'s
        (:func:`access.refusal_reasons`), else none."""
        reasons = ()
        if isinstance(permission, IsAuthorized):
            contexts = (
                access.usable_contexts(permission.contexts_for(obj))
                if new_rbac_context is None
                else [new_rbac_context]
            )
            reasons = access.refusal_reasons(
                request,
                view_permission(request, self),
                contexts,
                access.cel_resource(request, obj),
            )
        try:
            self.permission_denied(
                request,
                message=getattr(permission, "message", None),
                code=getattr(permission, "code", None),
            )
        except APIException as exc:
            exc.reasons = reasons
            raise

    def _persisted_instance(self, instance, db):
        """
        Refresh the saved `instance` from `db` (for the response) and return a fresh
        copy read from `db` for the checks: through `get_queryset()`, so annotations
        are present, else (if it left the queryset) the base manager
        (:func:`access.persisted_copy`).
        """
        return access.persisted_copy(instance, db, self.get_queryset())

    def _written_contexts(self, instance):
        """
        Every rbac context of `instance`: its `rbac_context` and `rbac_contexts`
        (:func:`access.written_contexts`), plus those from the `contexts_for` of
        any permission (nested ones included) that overrides `IsAuthorized`'s.
        """
        leaves = self._permission_leaves()
        extra = [c for c in map(custom_contexts_for, leaves) if c is not None]
        return access.written_contexts(instance, extra)

    def check_not_reserved_context(self, instance):
        """
        Raise a DRF `ValidationError` (400, code ``reserved_rbac_context``) if
        any of `instance`'s contexts is reserved
        (:func:`access.is_reserved_context`). An extension point: ``SaveCheck``
        calls it after the save.
        """
        try:
            access.check_not_reserved(self._written_contexts(instance))
        except access.ReservedContext as exc:
            raise drf_error(exc) from None


class RoleViewSet(AccessControlledModelViewSet):
    queryset = Role.objects.all()
    serializer_class = RoleSerializer

    @property
    def resource_type_iri(self):
        return Role.resource_type.iri


class RoleAssignmentViewSet(AccessControlledModelViewSet):
    # `user` is loaded for the USER_IRI hook (one query, not one per row).
    queryset = RoleAssignment.objects.select_related("user")
    serializer_class = RoleAssignmentSerializer

    @property
    def resource_type_iri(self):
        return RoleAssignment.resource_type.iri


class UserViewSet(AccessControlledModelViewSet):
    """
    API which allows users to be viewed or edited.
    TODO restrict queryset to authorized contexts for user
    """

    queryset = get_user_model().objects.all()
    serializer_class = UserSerializer
    pagination_class = DefaultPageNumberPagination

    @property
    def resource_type_iri(self):
        return UserResourceType.iri


class UserRbacPolicyView(SemanticHTTPHeaders, APIView):
    """The requesting user's policy (``rbac.Policy``), with its schema and JSON-LD
    context Links."""

    permission_classes = [AllowAny]
    # JSON whatever the request asks for, as the ninja front end.
    renderer_classes = [JSONRenderer]
    content_negotiation_class = JSONOnlyNegotiation

    @property
    def resource_type_iri(self):
        return "rbac.Policy"

    @_opt_out_of_uniform_errors
    @scrudful(
        **semantic.link_options("rbac.Policy", front_end="drf"),
        error=problems.problem_entity(),
    )
    def get(self, request):
        user_policy = policy_for(request)
        return Response(user_policy.to_json())
