"""
scoped-rbac's own endpoints in the ninja front end, the counterpart of
:mod:`scoped_rbac.urls`::

    from ninja import NinjaAPI
    from scrudful.ninja import ScrudfulRouter

    from scoped_rbac.ninja import install_error_handlers
    from scoped_rbac.ninja.api import router as scoped_rbac_router

    api = NinjaAPI(urls_namespace="api", default_router=ScrudfulRouter())
    api.add_router("scoped-rbac/", scoped_rbac_router())
    install_error_handlers(api)  # before api.urls is read

    urlpatterns = [
        path("api/", api.urls),
        path("semantic/", include("scoped_rbac.semantic_urls")),
    ]

The user is the session's (Django's ``request.user``) unless a ninja auth class
authenticates one (``request.auth``) or ``SCOPED_RBAC["NINJA_USER"]`` gives one.
ninja's views are CSRF-exempt, so for the session's user the building blocks
check CSRF themselves, as DRF's ``SessionAuthentication`` does: an unsafe request
of an authenticated session user without a valid CSRF token is a 403. A
``NINJA_USER`` hook that returns the session's user (e.g. ``lambda request:
request.user``) bypasses that check: use it only for users authenticated
otherwise (e.g. by a token). Request bodies are JSON only (415 otherwise), as on
the DRF front end.
"""

from django.urls import NoReverseMatch
from scrudful.ninja import ScrudfulRouter, scrudful

from .. import iris, problems, semantic
from ..access import policy_for
from ..models import Role, RoleAssignment
from .blocks import detail_iri, resolve_user
from .crud import crud_router, serves_detail_of
from .schemas import (
    ROLE_ASSIGNMENT_DETAIL,
    ROLE_DETAIL,
    RoleAssignmentIn,
    RoleAssignmentOut,
    RoleAssignmentPatch,
    RoleIn,
    RoleOut,
    RolePatch,
)

__all__ = ["router"]

iris.register_role_detail_route(ROLE_DETAIL, serves_detail_of(Role.resource_type.iri))


def _role_iri(request, pk):
    """The ninja detail URL of Role `pk`, for a request that is not DRF's."""
    if hasattr(request, "versioning_scheme"):
        return None
    try:
        return detail_iri(request, ROLE_DETAIL, pk)
    except NoReverseMatch:
        return None


iris.register_role_iri_builder(_role_iri)


def router() -> ScrudfulRouter:
    """
    A new ``ScrudfulRouter`` with scoped-rbac's endpoints, as the DRF front end
    serves them under :mod:`scoped_rbac.urls`:

    - ``roles/`` and ``roles/{pk}/``: ``rbac.Role``;
    - ``role-assignments/`` and ``role-assignments/{pk}/``:
      ``rbac.RoleAssignment``;
    - ``GET`` / ``HEAD user-rbac-policy/``: the requesting user's policy
      (``rbac.Policy``, ``RootPolicy.to_json()``), with its schema and context
      Links, open to everyone (as the DRF view is).

    The roles and role assignments use the shipped schemas.
    """
    root = ScrudfulRouter()
    root.add_router(
        "roles",
        crud_router(
            model=Role,
            iri=Role.resource_type.iri,
            schema_in=RoleIn,
            schema_out=RoleOut,
            schema_patch=RolePatch,
            url_name=ROLE_DETAIL,
            schema=semantic.shipped_schema(Role.resource_type.iri),
        ),
    )
    root.add_router(
        "role-assignments",
        crud_router(
            model=RoleAssignment,
            iri=RoleAssignment.resource_type.iri,
            schema_in=RoleAssignmentIn,
            schema_out=RoleAssignmentOut,
            schema_patch=RoleAssignmentPatch,
            # `user` is loaded for the USER_IRI hook (one query, not one per row).
            queryset=RoleAssignment.objects.select_related("user"),
            url_name=ROLE_ASSIGNMENT_DETAIL,
            schema=semantic.shipped_schema(RoleAssignment.resource_type.iri),
        ),
    )

    @root.api_operation(
        ["GET", "HEAD"],
        "/user-rbac-policy/",
        response=dict,
        url_name="scoped-rbac-user-rbac-policy",
        operation_id="scoped_rbac_user_rbac_policy",
    )
    @scrudful(
        **semantic.link_options("rbac.Policy", front_end="ninja"),
        # No problem entity (Links, media type) with uniform errors off.
        **(
            {"error": problems.problem_entity()}
            if problems.uniform_errors("ninja")
            else {}
        ),
    )
    def user_rbac_policy(request):
        resolve_user(request)
        return policy_for(request).to_json()

    return root
