from rest_framework.filters import BaseFilterBackend

from .access import filter_authorized, scope_by_context
from .permissions import http_action_iri_for, policy_for
from .policy import Permission


class RbacFilter(BaseFilterBackend):
    """
    Filter that only allows users to see the objects they're authorized to access for
    the request. GET and HEAD are filtered; other methods are checked per object.

    A list is filtered per object (`filter_authorized`). A request for one object
    (the view's lookup keyword is in its URL keywords) is filtered by context only
    (`scope_by_context`): a condition is decided once, by the object check.
    """

    def filter_queryset(self, request, queryset, view):
        if request.method in ("GET", "HEAD"):
            return self.filter_queryset_for_get(request, queryset, view)
        else:
            return queryset

    def filter_queryset_for_get(self, request, queryset, view):
        permission = Permission(
            http_action_iri_for(request), view.resource_type_iri_for(request)
        )
        if self.is_detail_request(view):
            return scope_by_context(queryset, policy_for(request), permission)
        return filter_authorized(queryset, policy_for(request), permission)

    @staticmethod
    def is_detail_request(view):
        """True if `view` is handling a request for one object: its
        ``lookup_url_kwarg`` (or ``lookup_field``) is in its URL keywords."""
        lookup = getattr(view, "lookup_url_kwarg", None) or getattr(
            view, "lookup_field", None
        )
        return lookup is not None and lookup in (getattr(view, "kwargs", None) or {})
