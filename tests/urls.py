from django.urls import include, path, re_path
from ninja import NinjaAPI
from rest_framework.permissions import AllowAny
from rest_framework.schemas import get_schema_view
from scrudful.ninja import ScrudfulRouter
from scrudful.rest_framework import hsr_urls

import scoped_rbac.ninja.api
import scoped_rbac.urls
from scoped_rbac.ninja import install_error_handlers
from scoped_rbac.rest import UserViewSet

from . import (
    aliased_example,
    folder_example,
    multi_example,
    rest,
    undeleted_example,
    worked_example,
    writable_pk_example,
)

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
    r"example-access-controlled-models", worked_example.WorkedExampleViewSet
)
# A writable primary key (the parity suite's primary key change).
example_router.register(
    r"example-uuid-pk-models", writable_pk_example.WritablePkViewSet
)
# A default manager that hides rows (the parity suite's hidden rows).
example_router.register(r"example-undeleted-models", undeleted_example.UndeletedViewSet)
# A multi-context resource (the parity suite's list and non-object bodies).
example_router.register(
    r"example-with-multiple-contexts",
    multi_example.MultiViewSet,
    basename="examplewithmultiplecontexts",
)
# A resource type other than the model's, through an annotated queryset.
example_router.register(
    r"aliased-examples", aliased_example.AliasedViewSet, basename="aliasedexample"
)
# A column model whose contexts_for is its folder's context.
example_router.register(
    r"folder-docs", folder_example.FolderDocViewSet, basename="folderdoc"
)

# The DRF mount of the conformance suite. Its namespace makes DRF's
# NamespaceVersioning (the test settings' DEFAULT_VERSIONING_CLASS) reverse the
# detail URLs of a request to this mount under this mount.
drf_patterns = [
    path("scoped-rbac/", include(scoped_rbac.urls)),
    path("example/", include(example_router.urls)),
]

# The ninja mount of the conformance suite. No API-wide auth: the user is
# Django's (the session's), whose unsafe requests the building blocks check for
# CSRF, and a denial of the anonymous user is a 401, as in DRF.
ninja_api = NinjaAPI(
    urls_namespace="ninja", default_router=ScrudfulRouter(), docs_url=None
)
ninja_api.add_router("scoped-rbac/", scoped_rbac.ninja.api.router())
ninja_api.add_router(
    "example/example-access-controlled-models/", worked_example.ninja_router()
)
ninja_api.add_router(
    "example/example-uuid-pk-models/", writable_pk_example.ninja_router()
)
ninja_api.add_router(
    "example/example-undeleted-models/", undeleted_example.ninja_router()
)
ninja_api.add_router(
    "example/example-with-multiple-contexts/", multi_example.ninja_router()
)
ninja_api.add_router("example/aliased-examples/", aliased_example.ninja_router())
ninja_api.add_router("example/folder-docs/", folder_example.ninja_router())
install_error_handlers(ninja_api)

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
    path("ninja/", ninja_api.urls),
    # The HTTP Schema Resources the DRF views' Links point to (root URLconf only).
    path("", include(hsr_urls())),
]
