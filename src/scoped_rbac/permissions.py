try:
    import rest_framework  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "scoped_rbac.permissions needs Django REST framework: "
        "pip install 'django-scoped-rbac[drf]'"
    ) from exc

import logging

from rest_framework import permissions
from rest_framework.exceptions import (
    APIException,
    NotAuthenticated,
    NotFound,
    PermissionDenied,
    ValidationError,
)
from rest_framework.request import Request

from . import access, policy, problems
from .access import (  # noqa: F401  (re-exported)
    ALLOWED,
    NOT_ALLOWED,
    build_policy,
    policy_for,
    sum_policies,
)
from .rbac_contexts import SOME_CONTEXT

logger = logging.getLogger("scoped_rbac")


class AccessAPIError(APIException):
    """An :class:`~scoped_rbac.access.AccessError` as a DRF exception: its status
    (:func:`scoped_rbac.problems.from_access_error`), code and message, which the
    DRF exception handler answers as the ninja front end does (also with
    uniform errors off: ``{"detail": ...}``)."""

    def __init__(self, exc: access.AccessError):
        self.status_code, _ = problems.from_access_error(exc)
        super().__init__(exc.message, code=exc.code)


class AccessValidationError(ValidationError):
    """The DRF ``ValidationError`` standing for an access core error answered
    with a 400 (`access_error`: a ``ReservedContext``, ``PrimaryKeyChanged`` or
    ``InvalidContext``, subclasses included): the DRF exception handler answers
    it as the ninja front end does (:func:`scoped_rbac.problems.from_access_error`:
    its own code and message), with uniform errors on."""

    def __init__(self, detail, access_error, code=None):
        super().__init__(detail, code=code)
        self.access_error = access_error


def drf_error(exc, request=None):
    """The DRF exception equivalent to the access core's `exc`, same code: as
    the ninja front end answers it. An ``AccessDenied`` of an unauthenticated
    `request` (a DRF ``Request``) is ``NotAuthenticated``, as DRF's
    ``permission_denied`` decides it; either carries its ``reasons``, which the
    exception handler answers (:func:`scoped_rbac.rest.exception_handler`)."""
    if isinstance(exc, (access.ReservedContext, access.PrimaryKeyChanged)):
        return AccessValidationError(exc.message, exc, code=exc.code)
    if isinstance(exc, access.InvalidContext):
        # The code passing the message through, as the ninja front end gives it.
        from .serializers import SCOPED_RBAC_INVALID

        return AccessValidationError(
            {exc.field: [exc.message]}, exc, code=SCOPED_RBAC_INVALID
        )
    if isinstance(exc, access.ObjectNotFound):
        return NotFound(exc.message, code=exc.code)
    if isinstance(exc, access.AccessDenied):
        if (
            isinstance(request, Request)
            and request.authenticators
            and not request.successful_authenticator
        ):
            error = NotAuthenticated()
        else:
            error = PermissionDenied(exc.message, code=exc.code)
        error.reasons = exc.reasons
        return error
    return AccessAPIError(exc)


def custom_contexts_for(permission):
    """`permission`'s ``contexts_for`` if its class overrides
    ``IsAuthorized.contexts_for`` (the explicit signal of contexts other than
    the object's own: an override, even one returning ``super()``'s, opts
    into per-object listing), else ``None``. ``access.object_contexts``
    itself is the default."""
    method = getattr(type(permission), "contexts_for", None)
    if method in (None, IsAuthorized.contexts_for, access.object_contexts):
        return None
    return permission.contexts_for


def view_permission(request, view) -> policy.Permission:
    """The request's action on the view's resource type
    (``view.resource_type_iri_for(request)``): every DRF check, request or
    object, names the type as the view does (as ninja's router's IRI), whatever
    the object's ``resource_type`` (a model need not have one)."""
    return policy.Permission(
        http_action_iri_for(request), view.resource_type_iri_for(request)
    )


# View classes already reported as lacking ``resource_type_iri_for``; each is logged
# once. Tests clear it between cases.
_REPORTED_VIEW_CLASSES: set[type] = set()


def http_action_iri_for(request):
    return access.action_iri_for(request.method)


def _deny_unconfigured(request, view) -> bool:
    """
    A view without ``resource_type_iri_for`` cannot be authorized: log the
    configuration error (once per view class) and deny.
    """
    view_class = type(view)
    if view_class not in _REPORTED_VIEW_CLASSES:
        _REPORTED_VIEW_CLASSES.add(view_class)
        logger.error(
            "IsAuthorized denied a request to %s.%s at %s: the view has no "
            "resource_type_iri_for, so it cannot be authorized. Use "
            "AccessControlledAPIView or set permission_classes explicitly "
            "(e.g. [AllowAny]) on the view.",
            view_class.__module__,
            view_class.__qualname__,
            request.path,
        )
    return False


class IsAuthorized(permissions.BasePermission):
    """
    Custom permission handling using the `rbac` model.

    Its checks answer ``True`` or ``False``, as DRF's composition (``|``,
    ``&``, ``~``) needs. Each first clears the request's record of reasons
    (:func:`access.record_reasons`); a refusal records its own, deferred, which
    DRF's 401 or 403 then carries (:func:`scoped_rbac.rest.exception_handler`).
    They are computed only then, so a refusal that another permission
    overrules costs nothing more. `AccessControlledAPIView` clears the record
    before its checks and after they pass, so an answer carries the reasons of
    the checks that refused it (with one known limitation, see
    `AccessControlledAPIView.check_permissions`).
    """

    def contexts_for(self, obj):
        return access.object_contexts(obj)

    def contexts_from(self, view, content):
        """The contexts the body `content` writes, or ``None`` when it writes
        none: the serializer's ``contexts_from`` when it has one, else the
        written column, ``rbac_context`` (:func:`access.body_contexts`). A
        model writing several contexts names them in its serializer's
        ``contexts_from``. `content` is a mapping (``{}`` for a JSON string,
        number or null), or the list of a list body (e.g. a bulk create),
        which a serializer's ``contexts_from`` must then handle. The
        serializer is the view's ``get_serializer_class()`` (when it has one),
        else its ``serializer_class``."""
        serializer_class = getattr(view, "serializer_class", None)
        get_serializer_class = getattr(view, "get_serializer_class", None)
        if callable(get_serializer_class):
            try:
                serializer_class = get_serializer_class()
            except AssertionError:
                pass  # GenericAPIView's, without a serializer_class

        if hasattr(serializer_class, "contexts_from"):
            return serializer_class.contexts_from(content)
        return access.body_contexts(content)

    def has_object_permission(self, request, view, obj):
        """
        Requires that the object is `AccessControlled`. A refusal records the
        reasons each of its contexts recorded (`has_context_permission`): one
        deferred record of them all, in order, each message once.
        """
        access.record_reasons(request, ())
        if not hasattr(view, "resource_type_iri_for"):
            return _deny_unconfigured(request, view)
        contexts = access.usable_contexts(self.contexts_for(obj))
        if not contexts:
            # An object with no contexts is granted by no role; only superusers
            # may act on it (access.may_act_on: a None user is anonymous).
            return access.may_act_on(request, view_permission(request, view), obj, [])
        refused = []  # What each context recorded, deferred.
        for context in contexts:
            if self.has_context_permission(request, view, obj, context):
                return True
            refused.append(access._recorded(request))
        access.record_reasons(request, lambda: access._union_of_reasons(refused))
        return False

    def has_context_permission(self, request, view, obj, context):
        """
        True if the request's action on `obj`'s resource type is allowed in
        `context`, with `obj` as the resource for any condition. A refusal
        records its reasons (:func:`access.refusal_reasons`), deferred.
        """
        access.record_reasons(request, ())
        if not hasattr(view, "resource_type_iri_for"):
            return _deny_unconfigured(request, view)
        permission = view_permission(request, view)
        if access.may_act_in(request, permission, context, obj):
            return True
        access.record_reasons(
            request,
            lambda: access.refusal_reasons(
                request, permission, [context], access.cel_resource(request, obj)
            ),
        )
        return False

    def has_permission(self, request, view):
        """
        Requires the view to be an `AccessControlledAPIView`. OPTIONS needs no
        grant, and a method the view does not serve is left to its 405.
        scrudful (0.10) builds an OPTIONS's ``Allow`` by calling this for each
        method, on a copy of the request with that method: a PUT or POST is
        then checked without its (absent) body (:func:`access.checks_allow`).
        A refusal records its reasons (`AccessDenied.reasons`).
        """
        access.record_reasons(request, ())
        if not hasattr(view, "resource_type_iri_for"):
            return _deny_unconfigured(request, view)
        if request.method == "OPTIONS":
            # OPTIONS needs no grant: scrudful answers it, and builds its Allow
            # by checking each method on a copy of the request (see above).
            return True
        if request.method not in getattr(view, "allowed_methods", (request.method,)):
            # Not served: let the view answer 405, as for any user.
            return True
        if request.method in ("PUT", "POST") and not access.checks_allow(request):
            # A body that is not an object or a list (a JSON string, number or
            # null) has no fields: {} to contexts_from, as in ninja. A list is
            # passed as it is to a serializer's contexts_from (a bulk create);
            # conditions read {} for it (fail closed). A PUT that writes no
            # context keeps the object's only on a view that checks where it
            # lands after the save (rbac_put_keeps_context, set by
            # AccessControlledModelViewSet): checked as a PATCH there, in ""
            # anywhere else (fail closed).
            content = access.contexts_body(request.data)
            rbac_contexts, resource, written = access.request_contexts(
                request.method,
                content,
                access.call_contexts_from(
                    lambda body: self.contexts_from(view, body),
                    content,
                    where=f"{type(self).__name__}.contexts_from of "
                    f"{type(view).__name__}",
                ),
                put_keeps_context=getattr(view, "rbac_put_keeps_context", False)
                is True,
            )
        else:
            resource = None
            rbac_contexts = [SOME_CONTEXT]
            written = False
        permission = view_permission(request, view)
        # A GET or HEAD has no resource here, so a grant conditional on the objects'
        # fields is undetermined. Let it through only to a view whose per-object
        # checks (list filtering, object permissions) follow and fail closed (#5).
        try:
            access.authorize_request(
                request,
                permission,
                rbac_contexts,
                resource,
                list_request=(
                    request.method in ("GET", "HEAD")
                    and self._defers_to_object_checks(request, view)
                ),
                written=written,
            )
        except access.AccessDenied as exc:
            refusal = exc  # `exc` is unbound when the except clause ends.
            access.record_reasons(request, lambda: refusal.reasons)
            return False
        except access.AccessError as exc:
            # E.g. a body naming a reserved context (400): a DRF exception, so
            # that DRF answers it with or without scoped-rbac's handler.
            raise drf_error(exc, request) from exc
        return True

    @staticmethod
    def _defers_to_object_checks(request, view):
        defers = getattr(view, "defers_to_object_checks", None)
        return defers is not None and defers(request) is True
