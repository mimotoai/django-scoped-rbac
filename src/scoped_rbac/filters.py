try:
    import rest_framework  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "scoped_rbac.filters needs Django REST framework: "
        "pip install 'django-scoped-rbac[drf]'"
    ) from exc

from rest_framework.exceptions import APIException
from rest_framework.filters import BaseFilterBackend

from . import problems
from .access import AccessError, ConditionalListTooLarge, scope_queryset
from .permissions import http_action_iri_for, policy_for
from .policy import Permission


class AccessAPIError(APIException):
    """An :class:`~scoped_rbac.access.AccessError` as a DRF exception: its status
    (:func:`scoped_rbac.problems.from_access_error`), code and message, which the
    DRF exception handler answers as the ninja front end does (also with
    uniform errors off: ``{"detail": ...}``)."""

    def __init__(self, exc: AccessError):
        self.status_code, _ = problems.from_access_error(exc)
        super().__init__(exc.message, code=exc.code)


class RbacFilter(BaseFilterBackend):
    """
    Filter that only allows users to see the objects they're authorized to access for
    the request. GET and HEAD are filtered; other methods are checked per object.

    A queryset is filtered per object (`filter_authorized`), except inside
    `AccessControlledAPIView.get_object` of a view with a top-level `IsAuthorized`
    permission, where it is filtered by context only (`scope_by_context`): the
    object check then decides a condition once.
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
        try:
            return scope_queryset(
                queryset,
                policy_for(request),
                permission,
                one_object=self.is_detail_request(request, view),
                request=request,
            )
        except ConditionalListTooLarge as exc:
            raise AccessAPIError(exc) from exc

    @staticmethod
    def is_detail_request(request, view):
        """True if `view` is looking up one object whose condition an object check
        decides: only while `AccessControlledAPIView.get_object` runs, on a view
        with a top-level `IsAuthorized` permission. The URL keywords are not used:
        a list route or a detail action may carry the lookup keyword too."""
        return getattr(view, "_rbac_one_object", False) is True
