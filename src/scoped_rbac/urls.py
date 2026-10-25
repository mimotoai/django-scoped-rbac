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


router = OpenRouter()
router.register(r"role-assignments", rest.RoleAssignmentViewSet)
router.register(r"roles", rest.RoleViewSet)

urlpatterns = router.urls + [
    path(
        "user-rbac-policy/", rest.UserRbacPolicyView.as_view(), name="user-rbac-policy"
    )
]
