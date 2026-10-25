from rest_framework.filters import BaseFilterBackend

from .access import filter_authorized
from .permissions import http_action_iri_for, policy_for
from .policy import Permission


class RbacFilter(BaseFilterBackend):
    """
    Filter that only allows users to see the objects they're authorized to access for
    the request. GET and HEAD are filtered; other methods are checked per object.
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
        return filter_authorized(queryset, policy_for(request), permission)
