"""Who ninja authorizes (``resolve_user``) when an API has an ``auth``: the
session's user only with a CSRF check on unsafe methods, however it arrives;
an ``auth`` whose ``request.auth`` is not a user is the anonymous user."""

import base64

import pytest
from asgiref.sync import sync_to_async
from django.contrib.auth import authenticate
from django.test import Client
from django.urls import include, path
from ninja import Form, NinjaAPI, Router
from ninja.security import APIKeyHeader, APIKeyQuery, HttpBasicAuth, HttpBearer
from rest_framework.authentication import (
    BasicAuthentication,
    SessionAuthentication,
    TokenAuthentication,
)
from rest_framework.authtoken.models import Token
from rest_framework.routers import SimpleRouter
from scrudful.ninja import ScrudfulRouter
from scrudful.rest_framework import hsr_urls

import scoped_rbac.ninja.api
from scoped_rbac import conf
from scoped_rbac.ninja import authorize_write, install_error_handlers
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


#: The Basic credentials of the `user` fixture, given the password "pw".
BASIC_TOKEN = base64.b64encode(b"context-a-admin:pw").decode()


class Basic(HttpBasicAuth):
    def authenticate(self, request, username, password):
        return authenticate(request, username=username, password=password)


class UnknownQueryKey(APIKeyQuery):
    param_name = "api_key"

    def authenticate(self, request, key):
        return None  # no key is valid


class UnknownHeaderKey(APIKeyHeader):
    param_name = "X-API-Key"

    def authenticate(self, request, key):
        return None


class KeyOrSession(APIKeyHeader):
    # ninja calls authenticate with key=None too: without a key, the session's.
    param_name = "X-API-Key"

    def authenticate(self, request, key):
        if key:
            return _named_user(key)
        return request.user if request.user.is_authenticated else None


class QueryKeyOrSession(APIKeyQuery):
    # ninja calls authenticate for any key: an unknown one, the session's user.
    param_name = "api_key"

    def authenticate(self, request, key):
        return _named_user(key) or (
            request.user if request.user.is_authenticated else None
        )


class BearerOrSession(HttpBearer):
    # Without an Authorization header, the session's user.
    def __call__(self, request):
        if not request.headers.get("Authorization"):
            return request.user if request.user.is_authenticated else None
        return super().__call__(request)

    def authenticate(self, request, token):
        return _named_user(token)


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


class SessionRoles(RoleViewSet):
    authentication_classes = [SessionAuthentication]


class BasicRoles(RoleViewSet):
    authentication_classes = [BasicAuthentication, SessionAuthentication]


def _drf_router(viewset):
    router = SimpleRouter()
    router.register("roles", viewset, basename="role")
    return router


token_router = _drf_router(TokenRoles)


def _publish_router():
    # An adopter's operation taking a form (what a cross-site HTML form sends).
    router = Router()

    @router.post("/publish")
    def publish(request, name: Form[str]):
        authorize_write(request, ROLE, [""])
        return {"by": request.user.username, "name": name}

    @router.post("/publish-async")
    async def publish_async(request, name: Form[str]):
        await sync_to_async(authorize_write)(request, ROLE, [""])
        return {"name": name}

    return router


def api(namespace, auth=None):
    built = NinjaAPI(
        urls_namespace=namespace,
        default_router=ScrudfulRouter(),
        docs_url=None,
        **({} if auth is None else {"auth": auth}),
    )
    built.add_router("scoped-rbac/", scoped_rbac.ninja.api.router())
    built.add_router("", _publish_router())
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
    path("basic/", api("basic", Basic()).urls),
    path("key-or-session/", api("key-or-session", KeyOrSession()).urls),
    path(
        "query-key-or-session/",
        api("query-key-or-session", QueryKeyOrSession()).urls,
    ),
    path("bearer-or-session/", api("bearer-or-session", BearerOrSession()).urls),
    path(
        "query-or-session/",
        api("query-or-session", [UnknownQueryKey(), async_session_auth]).urls,
    ),
    path(
        "header-or-session/",
        api("header-or-session", [UnknownHeaderKey(), async_session_auth]).urls,
    ),
    path("drf-session/scoped-rbac/", include(_drf_router(SessionRoles).urls)),
    path("drf-basic/scoped-rbac/", include(_drf_router(BasicRoles).urls)),
    path("drf/scoped-rbac/", include(token_router.urls)),
    path("semantic/", include("scoped_rbac.semantic_urls")),
    path("", include(hsr_urls())),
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
        ("bearer", {"HTTP_AUTHORIZATION": "Bearer {username}"}),
        ("basic", {"HTTP_AUTHORIZATION": "Basic {basic}"}),
    ],
)
def test_a_header_credential_that_authenticated_is_not_csrf_checked(
    user, mount, credential
):
    # The authenticator that succeeded read a credential a browser does not
    # send on its own (as DRF's Token / Basic authentication): not checked,
    # even with the same user's session cookie.
    user.set_password("pw")
    user.save()
    grant(user, {"http.POST": [ROLE], "http.GET": [ROLE]}, "")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    headers = {
        k: v.format(username=user.username, basic=BASIC_TOKEN)
        for k, v in credential.items()
    }

    response = post_role(client, mount, **headers)

    assert response.status_code == 201, response.content


@pytest.mark.parametrize(
    "mount, credential",
    [
        # An unknown key alongside a session auth: the session authenticated.
        ("query-or-session", {"QUERY_STRING": "api_key=garbage"}),
        ("header-or-session", {"HTTP_X_API_KEY": "garbage"}),
        # Credentials a browser re-sends on its own (an ambient Basic gate).
        ("async", {"HTTP_AUTHORIZATION": "Basic {basic}"}),
        ("authed", {"HTTP_AUTHORIZATION": "Custom anything"}),
        # A header-credential auth that fell back to the session: no credential
        # of its own on the request.
        ("key-or-session", {}),
        ("bearer-or-session", {}),
        ("query-key-or-session", {"QUERY_STRING": "api_key=garbage"}),
    ],
)
@pytest.mark.parametrize("form", [False, True])
def test_a_credential_the_session_authenticated_beside_is_csrf_checked(
    user, mount, credential, form
):
    # Only the authenticator that succeeded counts: the session's (or a plain
    # callable's) is always CSRF-checked, whatever else the request carries.
    grant(user, {"http.POST": [ROLE], "http.GET": [ROLE]}, "")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    headers = {k: v.format(basic=BASIC_TOKEN) for k, v in credential.items()}

    if form:
        response = client.post(f"/{mount}/publish", {"name": "evil"}, **headers)
    else:
        response = post_role(client, mount, **headers)

    assert response.status_code == 403, response.content
    assert b"CSRF Failed" in response.content


@pytest.mark.parametrize("authenticators, status", [("session", 403), ("basic", 201)])
def test_drf_decides_csrf_by_its_authenticator_too(user, authenticators, status):
    # DRF's parity of the two tests above, with Basic credentials and the
    # session cookie: SessionAuthentication alone checks CSRF (403), Basic
    # authentication that succeeded does not (201).
    user.set_password("pw")
    user.save()
    grant(user, {"http.POST": [ROLE], "http.GET": [ROLE]}, "")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)

    response = client.post(
        f"/drf-{authenticators}/scoped-rbac/roles/",
        {"definition": {}},
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Basic {BASIC_TOKEN}",
    )

    assert response.status_code == status, response.content


@pytest.mark.parametrize("mount", ["async", "reloaded"])
def test_the_session_user_is_csrf_checked_before_a_405(user, mount):
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)

    response = client.patch(
        f"/{mount}/scoped-rbac/roles/", "{}", content_type="application/json"
    )

    assert response.status_code == 403, response.content
    assert b"CSRF Failed" in response.content


@pytest.mark.parametrize(
    "mount, credential, status",
    [
        ("async", {}, 403),
        ("bearer", {"HTTP_AUTHORIZATION": "Bearer {username}"}, 200),
    ],
)
def test_an_async_operation_decides_csrf_as_a_sync_one(user, mount, credential, status):
    grant(user, {"http.POST": [ROLE]}, "")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    headers = {k: v.format(username=user.username) for k, v in credential.items()}

    response = client.post(f"/{mount}/publish-async", {"name": "x"}, **headers)

    assert response.status_code == status, response.content


def test_the_installed_ninja_authentication_loop_is_a_known_one():
    # The copy recording the authenticator was written from ninja 1.7.0 /
    # 1.7.1: another ninja must surface here (and fails closed meanwhile).
    from ninja.operation import AsyncOperation, Operation

    from scoped_rbac.ninja import _ninja_code

    for cls in (Operation, AsyncOperation):
        assert (
            _ninja_code.source_digest(cls._run_authentication)
            in (_ninja_code.KNOWN_RUN_AUTHENTICATION[cls.__name__])
        ), cls


@pytest.fixture
def unknown_ninja(monkeypatch, caplog):
    """ninja's authentication loop is not the code the copy was written from
    (its warning, logged as the API's routes are built, in `caplog`)."""
    import sys
    import types

    from django.test import override_settings

    from scoped_rbac.ninja import _ninja_code

    monkeypatch.setattr(
        _ninja_code,
        "KNOWN_RUN_AUTHENTICATION",
        {"Operation": frozenset(), "AsyncOperation": frozenset()},
    )
    _ninja_code.is_known_run_authentication.cache_clear()
    caplog.set_level("WARNING", logger="scoped_rbac")
    module = types.ModuleType("tests.unknown_ninja_urls")
    module.urlpatterns = [
        path("bearer/", api("unknown-bearer", Bearer()).urls),
        path("semantic/", include("scoped_rbac.semantic_urls")),
    ]
    monkeypatch.setitem(sys.modules, module.__name__, module)
    with override_settings(ROOT_URLCONF=module.__name__):
        yield
    _ninja_code.is_known_run_authentication.cache_clear()


@pytest.mark.parametrize("session, status", [(True, 403), (False, 201)])
def test_an_unknown_ninja_fails_closed(user, unknown_ninja, caplog, session, status):
    # The authenticator can't be told: every unsafe request by the session's
    # user is CSRF-checked; a token client without a session still works.
    grant(user, {"http.POST": [ROLE], "http.GET": [ROLE]}, "")
    client = Client(enforce_csrf_checks=True)
    if session:
        client.force_login(user)

    response = post_role(client, "bearer", HTTP_AUTHORIZATION=f"Bearer {user.username}")

    assert response.status_code == status, response.content
    warnings = [r.getMessage() for r in caplog.get_records("setup")]
    assert any("does not recognise" in message for message in warnings)


@pytest.mark.parametrize(
    "session, token, status",
    [(True, False, 403), (True, True, 201), (False, False, 201)],
)
def test_a_query_key_never_exempts_the_session_user(user, session, token, status):
    # Any page can add a query parameter to a form's action: a query key, even
    # a valid one, never exempts the session's user from the CSRF check. A
    # client without the session's cookie is unaffected.
    grant(user, {"http.POST": [ROLE], "http.GET": [ROLE]}, "")
    client = Client(enforce_csrf_checks=True)
    headers = {"QUERY_STRING": f"user_key={user.username}"}
    if session:
        client.force_login(user)
    if token:
        client.cookies["csrftoken"] = CSRF_SECRET
        headers["HTTP_X_CSRFTOKEN"] = CSRF_SECRET

    response = post_role(client, "query-key", **headers)

    assert response.status_code == status, response.content
