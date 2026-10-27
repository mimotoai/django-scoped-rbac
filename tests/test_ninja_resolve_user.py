"""Who ninja authorizes (``resolve_user``) when an API has an ``auth``: the
session's user only with a CSRF check on unsafe methods, however it arrives;
an ``auth`` whose ``request.auth`` is not a user is the anonymous user."""

import pytest
from django.test import Client
from django.urls import include, path
from ninja import NinjaAPI
from ninja.security import APIKeyHeader
from scrudful.ninja import ScrudfulRouter

import scoped_rbac.ninja.api
from scoped_rbac import conf
from scoped_rbac.ninja import install_error_handlers

from .helpers import ROLE, grant

pytestmark = [pytest.mark.urls(__name__), pytest.mark.django_db]


def session_auth(request):
    # A common ninja idiom: the session's user, through an auth callable.
    return request.user if request.user.is_authenticated else None


class Key(APIKeyHeader):
    param_name = "X-API-Key"

    def authenticate(self, request, key):
        return {"client": "public"} if key == "public-client" else None


def api(namespace, auth=None):
    built = NinjaAPI(
        urls_namespace=namespace,
        default_router=ScrudfulRouter(),
        docs_url=None,
        **({} if auth is None else {"auth": auth}),
    )
    built.add_router("scoped-rbac/", scoped_rbac.ninja.api.router())
    install_error_handlers(built)
    return built


urlpatterns = [
    path("plain/", api("plain").urls),
    path("authed/", api("authed", session_auth).urls),
    path("keyed/", api("keyed", Key()).urls),
    path("semantic/", include("scoped_rbac.semantic_urls")),
]


def post_role(client, mount, **headers):
    return client.post(
        f"/{mount}/scoped-rbac/roles/",
        {"definition": {}},
        content_type="application/json",
        **headers,
    )


@pytest.mark.parametrize("hook", [False, True])
@pytest.mark.parametrize("mount", ["plain", "authed"])
def test_the_session_user_is_csrf_checked_however_it_arrives(
    user, monkeypatch, mount, hook
):
    # From the session, an auth callable returning it (request.auth), or a
    # NINJA_USER hook returning it: a cookie alone never authorizes a write.
    if hook:
        monkeypatch.setattr(
            conf,
            "RESOLVED_SETTINGS",
            conf.Settings(
                [
                    *conf.scoped_rbac_settings().sources,
                    {"NINJA_USER": lambda request: request.user},
                ]
            ),
        )
    grant(user, {"http.POST": [ROLE], "http.GET": [ROLE]}, "")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)

    response = post_role(client, mount)

    assert response.status_code == 403, response.content
    assert b"CSRF Failed" in response.content


def test_an_auth_that_is_not_a_user_is_the_anonymous_user(user):
    # request.auth is not a user and no NINJA_USER hook maps it: anonymous,
    # never the session's user (whose cookie the request also carries).
    grant(user, {"http.GET": [ROLE, f"{ROLE}/list"], "http.POST": [ROLE]}, "")
    client = Client()
    client.force_login(user)
    key = {"HTTP_X_API_KEY": "public-client"}

    listed = client.get("/keyed/scoped-rbac/roles/", **key)
    created = post_role(client, "keyed", **key)

    assert listed.status_code == 401, listed.content
    assert created.status_code == 401, created.content
