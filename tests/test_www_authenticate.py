"""
The 401 challenge (``WWW-Authenticate``) of each front end with HTTP Basic
authentication (DRF's ``BasicAuthentication``, ninja's ``HttpBasicAuth``):
``Basic realm="api"``; session authentication (the parity suite's setup) sends
none. The configurations differ in one way: ninja's ``auth=Basic()`` requires
the credentials (an anonymous request is a 401 before any check), where DRF's
``BasicAuthentication`` lets an anonymous request through, to the anonymous
grants. Ending ninja's auth list with a callable that accepts every request
(``auth=[Basic(), lambda request: True]``) is DRF's configuration.
"""

import base64
import json
import sys
import types

import pytest
from django.contrib.auth import authenticate
from django.test import Client, override_settings
from django.urls import include, path
from ninja import NinjaAPI, Router
from ninja.security import HttpBasicAuth, django_auth
from rest_framework.authentication import BasicAuthentication
from scrudful.ninja import ScrudfulRouter
from scrudful.rest_framework import hsr_urls

import scoped_rbac.urls
from scoped_rbac import conf
from scoped_rbac.ninja import install_error_handlers

from . import worked_example

pytestmark = [pytest.mark.urls(__name__), pytest.mark.django_db]


class BasicViewSet(worked_example.WorkedExampleViewSet):
    authentication_classes = [BasicAuthentication]


class Basic(HttpBasicAuth):
    def authenticate(self, request, username, password):
        return authenticate(request, username=username, password=password)


drf_router = scoped_rbac.urls.OpenRouter()
drf_router.register(r"examples", BasicViewSet, basename="exampleaccesscontrolledmodel")

api = NinjaAPI(
    urls_namespace="www-authenticate-ninja",
    default_router=ScrudfulRouter(),
    docs_url=None,
    auth=Basic(),
)
api.add_router("examples/", worked_example.ninja_router())
install_error_handlers(api)

# DRF's BasicAuthentication: anonymous requests reach the anonymous grants.
open_api = NinjaAPI(
    urls_namespace="www-authenticate-open",
    default_router=ScrudfulRouter(),
    docs_url=None,
    auth=[Basic(), lambda request: True],
)
open_api.add_router("examples/", worked_example.ninja_router())
install_error_handlers(open_api)

# Two routers on one path, each with its own auth: GET Basic, POST session.
basic_get = Router()
session_post = Router()


@basic_get.get("/", auth=Basic())
def twin_get(request):
    return {"ok": True}


@session_post.post("/", auth=django_auth)
def twin_post(request):
    return {"ok": True}


twin_api = NinjaAPI(urls_namespace="www-authenticate-twin", docs_url=None)
twin_api.add_router("examples/", basic_get)
twin_api.add_router("examples/", session_post)
install_error_handlers(twin_api)

urlpatterns = [
    path("semantic/", include("scoped_rbac.semantic_urls")),
    path("drf/", include(drf_router.urls)),
    path("ninja/", api.urls),
    path("open/", open_api.urls),
    path("twin/", twin_api.urls),
    path("", include(hsr_urls())),
]


def basic(username, password):
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


@pytest.mark.parametrize(
    "headers", [{}, basic("nobody", "wrong")], ids=["anonymous", "bad-credentials"]
)
def test_basic_authentication_sends_the_same_challenge(headers):
    answers = {
        mount: Client().get(f"/{mount}/examples/", headers=headers)
        for mount in ("drf", "ninja")
    }

    for mount, response in answers.items():
        assert response.status_code == 401, (mount, response.content)
        assert response["WWW-Authenticate"] == 'Basic realm="api"', mount
    assert json.loads(answers["drf"].content) == json.loads(answers["ninja"].content)


@pytest.mark.urls("tests.urls")
def test_session_authentication_sends_no_challenge():
    # The parity suite's mounts (tests/urls.py): DRF's session authentication and
    # ninja without auth.
    for mount in ("drf", "ninja"):
        response = Client().get(f"/{mount}/scoped-rbac/roles/")
        assert response.status_code == 401
        assert "WWW-Authenticate" not in response, mount


def test_basic_authentication_challenge_with_uniform_errors_off(monkeypatch):
    # Native bodies, the same challenge: DRF's NotAuthenticated and ninja's 401.
    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"UNIFORM_ERRORS": False}])
    )
    native = NinjaAPI(
        urls_namespace="www-authenticate-native", docs_url=None, auth=Basic()
    )
    native.add_router("examples/", worked_example.ninja_router())
    install_error_handlers(native)
    module = types.ModuleType("tests.www_authenticate_native_urls")
    module.urlpatterns = [
        path("semantic/", include("scoped_rbac.semantic_urls")),
        path("drf/", include(drf_router.urls)),
        path("ninja/", native.urls),
        path("", include(hsr_urls())),
    ]
    monkeypatch.setitem(sys.modules, module.__name__, module)

    with override_settings(ROOT_URLCONF=module.__name__):
        monkeypatch.setattr(
            conf, "RESOLVED_SETTINGS", conf.Settings([{"UNIFORM_ERRORS": False}])
        )
        for mount in ("drf", "ninja"):
            response = Client().get(f"/{mount}/examples/")
            assert response.status_code == 401, (mount, response.content)
            assert response["WWW-Authenticate"] == 'Basic realm="api"', mount


def _answers(method, path, headers, mounts):
    return {
        mount: Client().generic(
            method,
            f"/{mount}/{path}",
            data="{}",
            content_type="application/json",
            headers=headers,
        )
        for mount in mounts
    }


def _seen(response):
    return (
        response.status_code,
        response.get("WWW-Authenticate"),
        response.get("Allow"),
    )


@pytest.mark.parametrize(
    "headers, ninja_mount",
    [
        # Bad credentials: refused by authentication on both, before the 405.
        (basic("nobody", "wrong"), "ninja"),
        # No credentials, or another scheme: DRF's Basic authentication lets
        # the request through as anonymous to its 405; so does a ninja auth
        # list ending with an accept-all callable ("open"). ninja's
        # auth=Basic() alone refuses it (401), as every request it gets.
        ({}, "open"),
        ({"Authorization": "Bearer x"}, "open"),
    ],
    ids=["bad-credentials", "anonymous", "other-scheme"],
)
@pytest.mark.parametrize(
    "method, item",
    [("PATCH", False), ("PUT", False), ("DELETE", False), ("POST", True)],
)
def test_authentication_comes_before_a_405(headers, ninja_mount, method, item):
    obj = worked_example.ExampleAccessControlledModel.objects.create(
        name="a", rbac_context="A"
    )
    path = f"examples/{obj.pk}/" if item else "examples/"
    answers = _answers(method, path, headers, ("drf", ninja_mount))

    assert _seen(answers[ninja_mount]) == _seen(answers["drf"]), {
        mount: response.content for mount, response in answers.items()
    }


@pytest.mark.parametrize("item", [False, True])
def test_options_ignores_ninja_auth(item):
    # scrudful's OPTIONS doesn't gate on ninja's auth: bad credentials make
    # the requester anonymous (scrudful 0.10), who may use OPTIONS only; DRF
    # authenticates first, so they are a 401 there.
    obj = worked_example.ExampleAccessControlledModel.objects.create(
        name="a", rbac_context="A"
    )
    path = f"examples/{obj.pk}/" if item else "examples/"
    answers = _answers("OPTIONS", path, basic("nobody", "wrong"), ("drf", "ninja"))

    assert answers["drf"].status_code == 401
    assert answers["ninja"].status_code == 204
    assert answers["ninja"]["Allow"] == "OPTIONS"


def test_each_url_pattern_gets_its_own_operations_challenge():
    # Two routers produce the same route: the pattern Django matched (the GET
    # router's, Basic) decides the challenge, as DRF's Basic authenticator does.
    drf = Client().get("/drf/examples/")
    twin = Client().get("/twin/examples/")

    assert twin.status_code == drf.status_code == 401, twin.content
    assert twin["WWW-Authenticate"] == drf["WWW-Authenticate"] == 'Basic realm="api"'


def test_an_anonymous_request_reaches_the_anonymous_grants_as_configured():
    # The test settings' POLICY_FOR_UNAUTHENTICATED grants GET on the worked
    # example in "": DRF's Basic authentication and ninja's auth list ending
    # with an accept-all callable let the anonymous request through to it;
    # ninja's auth=Basic() alone requires credentials (401).
    from .models import ExampleAccessControlledModel

    obj = ExampleAccessControlledModel.objects.create(name="a", rbac_context="")
    statuses = {
        mount: Client().get(f"/{mount}/examples/{obj.pk}/").status_code
        for mount in ("drf", "open", "ninja")
    }

    assert statuses == {"drf": 200, "open": 200, "ninja": 401}
