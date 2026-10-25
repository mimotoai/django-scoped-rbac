from django.urls import include, path, re_path
from rest_framework.permissions import AllowAny
from rest_framework.schemas import get_schema_view

import scoped_rbac.urls
from scoped_rbac.rest import UserViewSet

from . import rest

# from . import rest


router = scoped_rbac.urls.OpenRouter()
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

# The worked example of the conformance suite (tests/semantic), under each mount.
example_router = scoped_rbac.urls.OpenRouter()
example_router.register(
    r"example-access-controlled-models", rest.ExampleAccessControlledModelViewSet
)

# The DRF mount of the conformance suite. Its namespace makes DRF's
# NamespaceVersioning (the test settings' DEFAULT_VERSIONING_CLASS) reverse the
# detail URLs of a request to this mount under this mount.
drf_patterns = [
    path("scoped-rbac/", include(scoped_rbac.urls)),
    path("example/", include(example_router.urls)),
]

# router.registry.extend(scoped_rbac.urls.router.registry)
schema_view = get_schema_view("Test Scoped RBAC API", permission_classes=[AllowAny])

urlpatterns = [
    re_path(r"^api/", include(router.urls), name="api"),
    re_path(r"^api/scoped-rbac/", include(scoped_rbac.urls), name="scoped-rbac"),
    re_path(r"^api/semantic/", include("scoped_rbac.semantic_urls")),
    re_path(r"^api/schema", schema_view, name="api-schema"),
    re_path(
        r"^api/rest-framework/auth",
        include("rest_framework.urls", namespace="rest_framework"),
    ),
    path("drf/", include((drf_patterns, "drf"), namespace="drf")),
]
