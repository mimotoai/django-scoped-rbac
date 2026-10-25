from rest_framework import permissions

from . import access, policy
from .access import (  # noqa: F401  (re-exported)
    ALLOWED,
    NOT_ALLOWED,
    build_policy,
    sum_policies,
)
from .models import RoleAssignment
from .rbac_contexts import DEFAULT_CONTEXT, SOME_CONTEXT


def policy_for(request):
    """See :func:`scoped_rbac.access.policy_for`."""
    return access.policy_for(request, assignment_manager=RoleAssignment.objects)


def http_action_iri_for(request):
    return access.action_iri_for(request.method)


class IsAuthorized(permissions.BasePermission):
    """
    Custom permission handling using the `rbac` model.
    """

    def contexts_for(self, obj):
        return access.object_contexts(obj)

    def contexts_from(self, view, content):
        if hasattr(view.serializer_class, "contexts_from"):
            return view.serializer_class.contexts_from(content)
        return [content.get("rbac_context", DEFAULT_CONTEXT)]

    def has_object_permission(self, request, view, obj):
        """
        Requires that the object is `AccessControlled`.
        """
        if not hasattr(view, "resource_type_iri_for"):
            return True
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
            return True
        return access.may_act_in(
            request,
            policy.Permission(http_action_iri_for(request), obj.resource_type.iri),
            context,
            obj,
        )

    def has_permission(self, request, view):
        """
        Requires the view to be an `AccessControlledAPIView`.
        """
        if not hasattr(view, "resource_type_iri_for"):
            return True
        if request.method in ("PUT", "POST"):
            resource = request.data if request.method in ("PUT", "POST") else None
            rbac_contexts = self.contexts_from(view, resource)
        else:
            resource = None
            rbac_contexts = [SOME_CONTEXT]
        permission = policy.Permission(
            http_action_iri_for(request), view.resource_type_iri_for(request)
        )
        return access.may_request(request, permission, rbac_contexts, resource)
