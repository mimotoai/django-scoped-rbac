try:
    import rest_framework  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "scoped_rbac.urls needs Django REST framework: "
        "pip install 'django-scoped-rbac[drf]'"
    ) from exc

from django.urls import path
from rest_framework.permissions import AllowAny
from rest_framework.routers import APIRootView, DefaultRouter

from . import rest


class OpenAPIRootView(APIRootView):
    """The API root is not an RBAC resource; it opts out of ``IsAuthorized``."""

    permission_classes = [AllowAny]


class OpenRouter(DefaultRouter):
    """A ``DefaultRouter`` whose API root is open (``AllowAny``), for projects
    that set ``IsAuthorized`` as the default permission class."""

    APIRootView = OpenAPIRootView


# No format suffix routes (".json") and no API root: scoped-rbac's resources
# are served as JSON at their own URLs only, as the ninja front end serves them.
router = OpenRouter()
router.include_format_suffixes = False
router.include_root_view = False
router.register(r"role-assignments", rest.RoleAssignmentViewSet)
router.register(r"roles", rest.RoleViewSet)

urlpatterns = router.urls + [
    path(
        "user-rbac-policy/", rest.UserRbacPolicyView.as_view(), name="user-rbac-policy"
    )
]
