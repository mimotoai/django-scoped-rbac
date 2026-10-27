"""Who ninja authorizes (``resolve_user``) when an API has an ``auth``: the
session's user only with a CSRF check on unsafe methods, however it arrives;
an ``auth`` whose ``request.auth`` is not a user is the anonymous user."""

import pytest
from django.test import Client
from django.urls import include, path
from ninja import NinjaAPI
from ninja.security import APIKeyHeader, APIKeyQuery, HttpBearer
from rest_framework.authentication import SessionAuthentication, TokenAuthentication
from rest_framework.authtoken.models import Token
from rest_framework.routers import SimpleRouter
from scrudful.ninja import ScrudfulRouter

import scoped_rbac.ninja.api
from scoped_rbac import conf
from scoped_rbac.ninja import install_error_handlers
from scoped_rbac.rest import RoleViewSet

from .helpers import ROLE, grant

pytestmark = [pytest.mark.urls(__name__), pytest.mark.django_db]


def session_auth(request):
    # A common ninja idiom: the session's user, through an auth callable.
    return request.user if request.user.is_authenticated else None


async def async_session_auth(request):
    # Django's async accessor for the session's user (its own object).
    user = await request.auser()
    return user if user.is_authenticated else None


def reloaded_session_auth(request):
    # The session's user, read again (another object, the same user).
    from django.contrib.auth import get_user_model

    if not request.user.is_authenticated:
        return None
    return get_user_model().objects.get(pk=request.user.pk)


def _named_user(key):
    from django.contrib.auth import get_user_model

    return get_user_model().objects.filter(username=key).first()


class UserKeyHeader(APIKeyHeader):
    param_name = "X-User-Key"

    def authenticate(self, request, key):
        return _named_user(key)


class UserKeyQuery(APIKeyQuery):
    param_name = "user_key"

    def authenticate(self, request, key):
        return _named_user(key)


class Key(APIKeyHeader):
    param_name = "X-API-Key"

    def authenticate(self, request, key):
        return {"client": "public"} if key == "public-client" else None


class Bearer(HttpBearer):
    def authenticate(self, request, token):
        # A token naming a user: a fresh User object, as a token lookup gives.
        from django.contrib.auth import get_user_model

        return get_user_model().objects.filter(username=token).first()


class TokenRoles(RoleViewSet):
    authentication_classes = [TokenAuthentication, SessionAuthentication]


token_router = SimpleRouter()
token_router.register("roles", TokenRoles, basename="role")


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
    path("bearer/", api("bearer", Bearer()).urls),
    path("async/", api("async", async_session_auth).urls),
    path("reloaded/", api("reloaded", reloaded_session_auth).urls),
    path("header-key/", api("header-key", UserKeyHeader()).urls),
    path("query-key/", api("query-key", UserKeyQuery()).urls),
    path("drf/scoped-rbac/", include(token_router.urls)),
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


@pytest.mark.parametrize("method, route", [("POST", "roles/"), ("PATCH", "roles/")])
def test_a_token_user_with_the_session_cookie_is_not_csrf_checked(user, method, route):
    # Authenticated by a token (a fresh user object, though the same user as
    # the session's): no CSRF check, as DRF's [TokenAuthentication,
    # SessionAuthentication] has it, for a write and before a 405.
    grant(user, {"http.POST": [ROLE], "http.GET": [ROLE]}, "")
    token = Token.objects.create(user=user)
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    statuses = {}
    for mount, header in (
        ("drf", f"Token {token.key}"),
        ("bearer", f"Bearer {user.username}"),
    ):
        response = client.generic(
            method,
            f"/{mount}/scoped-rbac/{route}",
            '{"definition": {}}',
            content_type="application/json",
            headers={"Authorization": header},
        )
        statuses[mount] = response.status_code

    expected = 201 if method == "POST" else 405
    assert statuses == {"drf": expected, "bearer": expected}


CSRF_SECRET = "a" * 32


@pytest.mark.parametrize("token", [False, True])
@pytest.mark.parametrize("mount", ["async", "reloaded", "hook-reloaded"])
def test_the_session_user_read_again_is_csrf_checked(user, monkeypatch, mount, token):
    # However the session's user is obtained (request.auser(), read again by
    # an auth or a NINJA_USER hook), a request carrying only the cookie is
    # CSRF-checked: refused without the token, allowed with it.
    if mount == "hook-reloaded":
        monkeypatch.setattr(
            conf,
            "RESOLVED_SETTINGS",
            conf.Settings(
                [
                    *conf.scoped_rbac_settings().sources,
                    {"NINJA_USER": reloaded_session_auth},
                ]
            ),
        )
        mount = "plain"
    grant(user, {"http.POST": [ROLE], "http.GET": [ROLE]}, "")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    headers = {}
    if token:
        client.cookies["csrftoken"] = CSRF_SECRET
        headers = {"HTTP_X_CSRFTOKEN": CSRF_SECRET}

    response = post_role(client, mount, **headers)

    if token:
        assert response.status_code == 201, response.content
    else:
        assert response.status_code == 403, response.content
        assert b"CSRF Failed" in response.content


@pytest.mark.parametrize(
    "mount, credential",
    [
        ("header-key", {"HTTP_X_USER_KEY": "{username}"}),
        ("query-key", {"QUERY_STRING": "user_key={username}"}),
        # An Authorization header is not a browser's cookie-only request, even
        # if the auth then gives the session's user.
        ("authed", {"HTTP_AUTHORIZATION": "Custom anything"}),
    ],
)
def test_a_non_cookie_credential_with_the_session_cookie_is_not_csrf_checked(
    user, mount, credential
):
    grant(user, {"http.POST": [ROLE], "http.GET": [ROLE]}, "")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    headers = {k: v.format(username=user.username) for k, v in credential.items()}

    response = post_role(client, mount, **headers)

    assert response.status_code == 201, response.content


@pytest.mark.parametrize("mount", ["async", "reloaded"])
def test_the_session_user_is_csrf_checked_before_a_405(user, mount):
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)

    response = client.patch(
        f"/{mount}/scoped-rbac/roles/", "{}", content_type="application/json"
    )

    assert response.status_code == 403, response.content
    assert b"CSRF Failed" in response.content
