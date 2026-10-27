try:
    import rest_framework  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "scoped_rbac.filters needs Django REST framework: "
        "pip install 'django-scoped-rbac[drf]'"
    ) from exc

from rest_framework.filters import BaseFilterBackend

from .access import AnyOf, ConditionalListTooLarge, exclude_reserved, scope_queryset
from .permissions import (  # noqa: F401  (AccessAPIError re-exported)
    AccessAPIError,
    custom_contexts_for,
    http_action_iri_for,
    policy_for,
)
from .policy import Permission


class RbacFilter(BaseFilterBackend):
    """
    Filter that only allows users to see the objects they're authorized to access for
    the request. GET and HEAD are filtered; other methods are checked per object.

    A queryset is filtered per object (`filter_authorized`), except inside
    `AccessControlledAPIView.get_object` of a view whose permissions pass only
    when an `IsAuthorized` passes (see `get_object`), where it is filtered by
    context only (`scope_by_context`): the object check then decides a condition
    once. Objects stored in a reserved context (an ``rbac_context`` starting
    with ``__`` or equal to ``*``) are never kept, for any method; one reserved
    only once normalised (e.g. ``"\\u200b__x"``), which only a write that
    bypasses the API can store (model-level validation: GitLab #47), may be
    listed, but every detail request answers 404 for it.
    """

    def filter_queryset(self, request, queryset, view):
        if request.method in ("GET", "HEAD"):
            return self.filter_queryset_for_get(request, queryset, view)
        # Other methods are checked per object; an object stored in a reserved
        # context is missing to them too (access.exclude_reserved).
        return exclude_reserved(queryset)

    def filter_queryset_for_get(self, request, queryset, view):
        permission = Permission(
            http_action_iri_for(request), view.resource_type_iri_for(request)
        )
        try:
            return scope_queryset(
                queryset,
                policy_for(request),
                permission,
                one_object=self.is_detail_request(request, view),
                request=request,
                contexts_for=self.contexts_for(view),
            )
        except ConditionalListTooLarge as exc:
            raise AccessAPIError(exc) from exc

    @staticmethod
    def contexts_for(view):
        """
        The contexts the list and the detail lookup of `view` are filtered by,
        as its object checks read them (``None``: the default contexts):

        - if an ``IsAuthorized`` (or subclass) that must pass (top-level, or an
          operand of ``&``) overrides ``IsAuthorized.contexts_for``, the
          ``contexts_for`` of every such permission: an object is listed only
          if each allows it, as each must for its detail;
        - else, if any ``IsAuthorized`` (under ``|`` or ``~``, too) overrides it,
          any of every ``IsAuthorized``'s ``contexts_for``
          (``access.AnyOf``): an object is listed if one of them allows it, as
          ``|`` passes its detail.

        With one, the list is filtered per object and a detail lookup is not
        narrowed by the ``rbac_context`` column.
        """
        anded = getattr(view, "_anded_rbac_permissions", None)
        anded = anded() if anded is not None else []
        if any(custom_contexts_for(leaf) is not None for leaf in anded):
            return [leaf.contexts_for for leaf in anded]
        leaves = getattr(view, "_rbac_permissions", None)
        leaves = leaves() if leaves is not None else []
        if any(custom_contexts_for(leaf) is not None for leaf in leaves):
            return [AnyOf([leaf.contexts_for for leaf in leaves])]
        return None

    @staticmethod
    def is_detail_request(request, view):
        """True if `view` is looking up one object whose condition an object check
        decides: only while `AccessControlledAPIView.get_object` runs, on a view
        with a top-level `IsAuthorized` permission. The URL keywords are not used:
        a list route or a detail action may carry the lookup keyword too."""
        return getattr(view, "_rbac_one_object", False) is True
