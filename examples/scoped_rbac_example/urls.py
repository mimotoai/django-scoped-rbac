"""scoped_rbac_example URL Configuration

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/5.2/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""

from django.contrib import admin
from django.urls import include, path, re_path
from ninja import NinjaAPI
from rest_framework.permissions import AllowAny
from rest_framework.schemas import get_schema_view
from scrudful.ninja import ScrudfulRouter
from scrudful.rest_framework import hsr_urls

import scoped_rbac.ninja.api
import scoped_rbac.urls
from scoped_rbac.ninja import install_error_handlers

router = scoped_rbac.urls.OpenRouter()
router.registry.extend(scoped_rbac.urls.router.registry)
# Non-RBAC DRF views need an explicit permission class, as IsAuthorized (the
# default) denies a view that cannot be authorized.
schema_view = get_schema_view(
    "Example Django Scoped RBAC API", permission_classes=[AllowAny]
)

# The same endpoints for django-ninja, with the same responses. Mounted with
# DRF's, so both front ends serve rbac.Role and rbac.RoleAssignment, whose
# schemas scoped-rbac ships.
ninja_api = NinjaAPI(
    title="Example Django Scoped RBAC API (ninja)",
    urls_namespace="ninja",
    default_router=ScrudfulRouter(),
    docs_url=None,
)
ninja_api.add_router("scoped-rbac/", scoped_rbac.ninja.api.router())
# Before the API's urls are read.
install_error_handlers(ninja_api)

urlpatterns = [
    path("admin/", admin.site.urls),
    re_path(r"^api/", include(router.urls), name="api"),
    # The schemas and JSON-LD contexts the responses' Links point to.
    path("api/semantic/", include("scoped_rbac.semantic_urls")),
    re_path(r"^api/schemas", schema_view, name="api-schema"),
    path("ninja/", ninja_api.urls),
    re_path(
        r"^api/rest-framework/auth",
        include("rest_framework.urls", namespace="rest_framework"),
    ),
    # The HTTP Schema Resources the DRF views' Links point to (root URLconf only).
    path("", include(hsr_urls())),
]
