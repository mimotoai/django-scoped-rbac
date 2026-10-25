from django.urls import include, re_path
from rest_framework.permissions import AllowAny
from rest_framework.routers import APIRootView, DefaultRouter
from rest_framework.schemas import get_schema_view

import scoped_rbac.urls
from scoped_rbac.rest import UserViewSet

from . import rest

# from . import rest


class OpenAPIRootView(APIRootView):
    """The API root is not an RBAC resource; it opts out of IsAuthorized."""

    permission_classes = [AllowAny]


class OpenRouter(DefaultRouter):
    APIRootView = OpenAPIRootView


router = OpenRouter()
router.register(r"users", UserViewSet)
router.register(
    r"example-access-controlled-models", rest.ExampleAccessControlledModelViewSet
)
router.register(
    r"example-with-multiple-contexts", rest.ExampleMultipleContextsModelViewSet
)
router.register(
    r"example-derived-context-models", rest.ExampleDerivedContextModelViewSet
)
router.register(
    r"example-tagged-contexts-models", rest.ExampleTaggedContextsModelViewSet
)
router.register(
    r"example-cached-contexts-models", rest.ExampleCachedContextsModelViewSet
)

# router.registry.extend(scoped_rbac.urls.router.registry)
schema_view = get_schema_view("Test Scoped RBAC API", permission_classes=[AllowAny])

urlpatterns = [
    re_path(r"^api/", include(router.urls), name="api"),
    re_path(r"^api/scoped-rbac/", include(scoped_rbac.urls), name="scoped-rbac"),
    re_path(r"^api/schema", schema_view, name="api-schema"),
    re_path(
        r"^api/rest-framework/auth",
        include("rest_framework.urls", namespace="rest_framework"),
    ),
]
