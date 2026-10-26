try:
    import rest_framework  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "scoped_rbac.rest needs Django REST framework: "
        "pip install 'django-scoped-rbac[drf]'"
    ) from exc

import functools
import inspect
import re

from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.db import models, router
from django.http import Http404
from django.urls import NoReverseMatch
from rest_framework import status
from rest_framework.exceptions import (
    APIException,
    AuthenticationFailed,
    ErrorDetail,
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
from rest_framework.request import Request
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

from . import access, problems, semantic
from .filters import AccessAPIError, RbacFilter
from .models import (
    Role,
    RoleAssignment,
    UserResourceType,
    model_etag,
    model_modified_at,
)
from .permissions import IsAuthorized, policy_for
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


def _is_json(media_type):
    return isinstance(media_type, str) and (
        media_type == "application/json" or media_type.endswith("+json")
    )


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


class DefaultPageNumberPagination(PageNumberPagination):
    """DRF page-number pagination (``results``); no longer the default of
    `AccessControlledModelViewSet`, which uses `RbacPagination`."""

    page_size = 100


class RbacPagination(ScrudfulPagination):
    """
    scrudful's list envelope (``page`` from 1, ``page_size`` 100 by default and
    at most 1000), whose bad ``page`` / ``page_size`` errors carry the canonical
    validation codes: ``invalid`` (not an integer), ``min_value`` (below 1) and
    ``max_value`` (above `max_page_size`), as the ninja front end's do. Both
    parameters are reported at once.
    """

    def paginate_queryset(self, queryset, request, view=None):
        errors = {}
        for name, maximum in (
            (self.page_query_param, None),
            (self.page_size_query_param, self.max_page_size),
        ):
            error = _page_parameter_error(request.query_params.get(name), maximum)
            if error is not None:
                errors[name] = [error]
        if errors:
            raise ValidationError(errors)
        return super().paginate_queryset(queryset, request, view)

    def _integer(self, request, name, default, maximum):
        # scrudful's reading of page / page_size (int()), after
        # paginate_queryset validated them: read as ninja's are (_query_int).
        raw = request.query_params.get(name)
        return default if raw is None else _query_int(raw)


# A query parameter read as an int exactly as ninja's page parameters read it:
# pydantic-core 2's ``str_as_int`` (src/input/shared.rs, lax mode), restated
# here because the DRF front end does not depend on pydantic. tests/
# test_drf_front_end.py compares it with pydantic on a large set of spellings.

#: Rust's ``str::trim`` (Unicode White_Space; Python's ``str.strip()`` also
#: strips U+001C to U+001F).
_RUST_WHITESPACE = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
)
#: A JSON integer (jiter's ``NumberInt``).
_JSON_INT = re.compile(r"-?(?:0|[1-9][0-9]*)")


def _json_int(text):
    if _JSON_INT.fullmatch(text) is None:
        return None
    try:
        return int(text)
    except ValueError:  # more digits than int() reads (pydantic: too large)
        return None


def _strip_leading_zeros(text):
    if not text:
        return None
    if text[0] != "0":
        return text if text[0] in "123456789-" else None
    for index in range(1, len(text)):
        char = text[index]
        if char in "0_":
            continue
        if char in "123456789-":
            return text[index:]
        if char == ".":
            return text[index - 1 :]
        return None
    return text[-1]


def _strip_underscores(text):
    if text.startswith("_") or text.endswith("_") or "_" not in text or "__" in text:
        return None
    return text.replace("_", "")


def _clean_int(raw):
    text = raw.strip(_RUST_WHITESPACE)
    if text.startswith("+"):
        if text[1:].startswith("-"):
            return None
        text = text[1:]
    sign = ""
    if text.startswith("-"):
        if text[1:].startswith(("-", "+")):
            return None
        sign, text = "-", text[1:]
    text = _strip_leading_zeros(text)
    if text is None:
        return None
    point = text.find(".")
    if point != -1:
        decimals = text[point + 1 :]
        if decimals and set(decimals) == {"0"}:
            text = text[:point]
    stripped = _strip_underscores(text)
    if stripped is not None:
        return sign + stripped
    if len(raw) == len(text):
        return None
    return sign + text


def _query_int(raw):
    """`raw` (a query parameter) as the int ninja's page parameters (pydantic
    ints, lax mode) read it, or ``None`` where they reject it: ``" 2"``,
    ``"1_0"`` and ``"1.0"`` are ints; ``"1.5"``, ``"1e0"`` and non-ASCII digits
    (which ``int()`` reads: ``int("٣")`` is 3) are not."""
    value = _json_int(raw)
    if value is not None:
        return value
    cleaned = _clean_int(raw)
    return None if cleaned is None else _json_int(cleaned)


def _page_parameter_error(raw, maximum):
    if raw is None:
        return None
    value = _query_int(raw)
    if value is None:
        return ErrorDetail("A valid integer is required.", code="invalid")
    if value < 1:
        return ErrorDetail(
            "Ensure this value is greater than or equal to 1.", code="min_value"
        )
    if maximum is not None and value > maximum:
        return ErrorDetail(
            f"Ensure this value is less than or equal to {maximum}.", code="max_value"
        )
    return None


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

    It carries scrudful's ``scrudful_error_links`` marker, so OPTIONS describes the
    serializer's 400.
    """
    if isinstance(exc, access.AccessError):
        # Raised by the adopter's own code (e.g. a view calling
        # access.authorized_list): answered as the front ends answer it.
        exc = _drf_error(exc, context.get("request"))
        if isinstance(exc, NotAuthenticated):
            # The challenge APIView.handle_exception gives DRF's own
            # NotAuthenticated, which it saw before this conversion.
            view = context.get("view")
            request = context.get("request")
            get_header = getattr(view, "get_authenticate_header", None)
            header = get_header(request) if get_header and request else None
            if header:
                exc.auth_header = header
    response = scrudful_exception_handler(exc, context)
    if response is None:
        return response
    if not problems.uniform_errors("drf"):
        if isinstance(exc, (NotAuthenticated, AuthenticationFailed)):
            # The status stays the decided one (DRF would answer 403 without an
            # authenticator's WWW-Authenticate); the body is DRF's.
            response.status_code = 401
        return response
    status_code, body = _problem_for(exc, response)
    response.status_code = status_code
    response.data = body
    response.content_type = problems.PROBLEM_JSON
    if "Link" not in response:
        response["Link"] = PROBLEM_LINKS
    request = context.get("request")
    if isinstance(request, Request):
        _render_as_json(request, context.get("view"))
    return response


def _problem_for(exc, response):
    """The status and problem details answering `exc`."""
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


def _drf_error(exc, request=None):
    """The DRF exception equivalent to the access core's `exc`, same code: as
    the ninja front end answers it. An ``AccessDenied`` of an unauthenticated
    `request` (a DRF ``Request``) is ``NotAuthenticated``, as DRF's
    ``permission_denied`` decides it."""
    if isinstance(exc, (access.ReservedContext, access.PrimaryKeyChanged)):
        return ValidationError(exc.message, code=exc.code)
    if isinstance(exc, access.ObjectNotFound):
        return NotFound(exc.message, code=exc.code)
    if isinstance(exc, access.AccessDenied):
        if (
            isinstance(request, Request)
            and request.authenticators
            and not request.successful_authenticator
        ):
            return NotAuthenticated()
        return PermissionDenied(exc.message, code=exc.code)
    return AccessAPIError(exc)


class SemanticHTTPHeaders:
    """
    Send ``Allow`` only where it means something: on an OPTIONS response and a
    405. DRF adds it to every response, the ninja front end does not.
    """

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        if request.method != "OPTIONS" and response.status_code != 405:
            response.headers.pop("Allow", None)
        return response


def _href(view, request, obj):
    return view.detail_url(obj, request)


def _location(view, request, obj):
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
    def schema(view, request, **kwargs):
        iri = view.resource_type_iri
        return None if "/" in iri else semantic.schema_link(request, iri + suffix)

    def context(view, request, **kwargs):
        iri = view.resource_type_iri
        return None if "/" in iri else semantic.context_link(request, iri + suffix)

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

        While it runs, if a top-level entry of `get_permissions()` is an
        `IsAuthorized` (whose object check then decides the object's condition), the
        view is marked as looking up one object, so that `RbacFilter` narrows the
        queryset by context only. Otherwise (e.g. ``AllowAny``, or ``IsAuthorized``
        only inside a composition such as ``IsAuthorized | X``), and anywhere else,
        including a detail action or a list whose URL has a keyword named like the
        lookup, `RbacFilter` filters per object. An override must call
        ``super().get_object()``; otherwise the lookup is filtered per object, which
        is slower but correct.

        A `get_queryset()` that calls `filter_queryset` runs inside the lookup and
        gets the context-only scope; derive data from an unfiltered queryset with
        `access.filter_authorized` instead.
        """
        previous = getattr(self, "_rbac_one_object", False)
        self._rbac_one_object = any(
            isinstance(permission, IsAuthorized)
            for permission in self.get_permissions()
        )
        try:
            return super().get_object()
        except Http404:
            raise Http404 from None
        finally:
            self._rbac_one_object = previous

    def check_object_permissions(self, request, obj):
        """
        DRF's object permission check, except that a denial of an object the user
        cannot read (see `is_readable`) is a 404, for every method and every user:
        a 403 (or, for the anonymous user, a 401 `NotAuthenticated`) would reveal
        that the object exists. A readable object's denial stays 403 / 401.
        """
        try:
            super().check_object_permissions(request, obj)
        except (PermissionDenied, NotAuthenticated):
            if not self.is_readable(request, obj):
                raise Http404 from None
            raise

    def is_readable(self, request, obj):
        """
        True if any `IsAuthorized` (or subclass) in `get_permissions()`, including
        those nested in DRF's `&`, `|` and `~`, allows ``http.GET`` on `obj` in one
        of its `contexts_for(obj)`. A leaf under `~` counts like any other (as in
        `get_post_save_permissions`). True if there is no such permission, so that
        a denial by other permissions stays 403.
        """
        leaves = [
            leaf
            for permission in self.get_permissions()
            for leaf in _leaf_permissions(permission)
            if isinstance(leaf, IsAuthorized)
        ]
        if not leaves:
            return True
        return any(
            access.may_read(request, obj.resource_type.iri, obj, leaf.contexts_for(obj))
            for leaf in leaves
        )


class AccessControlledModelViewSet(AccessControlledAPIView, ModelViewSet):
    """
    A model viewset authorized by scoped-rbac and served as Semantic HTTP 0.1
    through scrudful 0.6. Each subclass is decorated with
    :func:`scrudful.rest_framework.scrudful_viewset` when it is created, with a
    ``Meta`` built by :meth:`scrudful_meta`. Request bodies are JSON only
    (``parser_classes = [JSONParser]``; set ``parser_classes`` to accept more).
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
    # JSON bodies only, as the ninja front end: another media type is a 415.
    parser_classes = [JSONParser]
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
            "href_func": _href,
            "location_func": _location,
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

    def get_success_headers(self, instance, request=None):
        try:
            return {"Location": self.detail_url(instance, request)}
        except (TypeError, KeyError, AttributeError, NoReverseMatch):
            return {}

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        self.perform_create(serializer)
        headers = self.get_success_headers(serializer.instance, request=request)
        return Response(
            serializer.data, status=status.HTTP_201_CREATED, headers=headers
        )

    def perform_create(self, serializer, **save_kwargs):
        """
        Call `serializer.save(**save_kwargs)` in a transaction on the model's write
        database and reject the new object (400, rolled back) if it is in a
        reserved context. With `many=True`, each created object in the result (a
        list, QuerySet or other iterable) is checked; items that are not saved model
        instances are not.

        Subclasses overriding this **MUST** call `super()`, passing any extra save
        arguments as `save_kwargs` (e.g. `owner=self.request.user`). Requires a
        transactional database backend, and `router.db_for_write` must not depend
        on mutable instance fields such as `rbac_context` (#42).
        """
        db = router.db_for_write(self.model_for(serializer))
        # A reserved context is rejected by `check_not_reserved_context` (the
        # `check_reserved` hook), which raises the ValidationError itself.
        try:
            self._save_check().create(
                lambda: self._save(serializer, save_kwargs), db=db
            )
        except access.AccessError as exc:
            raise _drf_error(exc) from exc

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
        on mutable instance fields such as `rbac_context` (#42). Relation-based `rbac_contexts` must query
        `self._state.db` (e.g. `self.tags.using(self._state.db)`), not the read
        router. The pre-save `get_object()` check runs outside the transaction, so
        a concurrent change before the save can be overwritten (#43).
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
            self._save_check().update(
                instance, lambda: self._save(serializer, save_kwargs), db=db
            )
        except access.AccessError as exc:
            raise _drf_error(exc) from exc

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
        return [
            leaf
            for permission in self.get_permissions()
            for leaf in _leaf_permissions(permission)
            if isinstance(leaf, IsAuthorized)
        ]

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
        """
        for permission in self.get_post_save_permissions():
            allowed = permission.has_object_permission(request, self, obj)
            if allowed and new_rbac_context is not None:
                has_context_permission = getattr(
                    permission, "has_context_permission", None
                )
                if has_context_permission is not None:
                    allowed = has_context_permission(
                        request, self, obj, new_rbac_context
                    )
            if not allowed:
                self.permission_denied(
                    request,
                    message=getattr(permission, "message", None),
                    code=getattr(permission, "code", None),
                )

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
        contexts = access.written_contexts(instance)
        for permission in self.get_permissions():
            for leaf in _leaf_permissions(permission):
                leaf_contexts_for = getattr(type(leaf), "contexts_for", None)
                if leaf_contexts_for not in (None, IsAuthorized.contexts_for):
                    contexts.extend(leaf.contexts_for(instance))
        return contexts

    def check_not_reserved_context(self, instance):
        """
        Raise a `ValidationError` (400, code `reserved_rbac_context`) if any of
        `instance`'s contexts is reserved (starts with `__` or is `*`, see
        `_is_reserved_context`).
        """
        try:
            access.check_not_reserved(self._written_contexts(instance))
        except access.ReservedContext as exc:
            raise ValidationError(exc.message, code=exc.code) from None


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
