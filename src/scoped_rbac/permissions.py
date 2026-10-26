try:
    import rest_framework  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "scoped_rbac.permissions needs Django REST framework: "
        "pip install 'django-scoped-rbac[drf]'"
    ) from exc

import logging
from collections.abc import Mapping

from rest_framework import permissions

from . import access, policy
from .access import (  # noqa: F401  (re-exported)
    ALLOWED,
    NOT_ALLOWED,
    build_policy,
    policy_for,
    sum_policies,
)
from .rbac_contexts import DEFAULT_CONTEXT, SOME_CONTEXT

logger = logging.getLogger("scoped_rbac")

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
    """

    def contexts_for(self, obj):
        return access.object_contexts(obj)

    def contexts_from(self, view, content):
        if hasattr(view.serializer_class, "contexts_from"):
            return view.serializer_class.contexts_from(content)
        if not isinstance(content, Mapping):
            # Not an object (e.g. a JSON list or null), which the serializer
            # then rejects: the default context, as for an object without one.
            return [DEFAULT_CONTEXT]
        return [content.get("rbac_context", DEFAULT_CONTEXT)]

    def has_object_permission(self, request, view, obj):
        """
        Requires that the object is `AccessControlled`.
        """
        if not hasattr(view, "resource_type_iri_for"):
            return _deny_unconfigured(request, view)
        contexts = self.contexts_for(obj)
        if not contexts:
            # An object with no contexts is granted by no role; only superusers
            # (whose policy_for allows everything) may act on it.
            return bool(request.user.is_superuser)
        return any(
            self.has_context_permission(request, view, obj, context)
            for context in contexts
        )

    def has_context_permission(self, request, view, obj, context):
        """
        True if the request's action on `obj`'s resource type is allowed in
        `context`, with `obj` as the resource for any condition.
        """
        if not hasattr(view, "resource_type_iri_for"):
            return _deny_unconfigured(request, view)
        return access.may_act_in(
            request,
            policy.Permission(http_action_iri_for(request), obj.resource_type.iri),
            context,
            obj,
        )

    def has_permission(self, request, view):
        """
        Requires the view to be an `AccessControlledAPIView`. OPTIONS needs no
        grant, and a method the view does not serve is left to its 405.
        """
        if not hasattr(view, "resource_type_iri_for"):
            return _deny_unconfigured(request, view)
        if request.method == "OPTIONS":
            # OPTIONS needs no grant: it describes the endpoint, not its objects.
            return True
        if request.method not in getattr(view, "allowed_methods", (request.method,)):
            # Not served: let the view answer 405, as for any user.
            return True
        if request.method in ("PUT", "POST"):
            content = request.data
            rbac_contexts = self.contexts_from(view, content)
            # A condition reads the body's fields: a body that is not an object
            # (a JSON list, string or null) has none, so a condition fails closed.
            resource = content if isinstance(content, Mapping) else {}
        else:
            resource = None
            rbac_contexts = [SOME_CONTEXT]
        permission = policy.Permission(
            http_action_iri_for(request), view.resource_type_iri_for(request)
        )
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
            )
        except access.AccessDenied:
            return False
        return True

    @staticmethod
    def _defers_to_object_checks(request, view):
        defers = getattr(view, "defers_to_object_checks", None)
        return defers is not None and defers(request) is True
