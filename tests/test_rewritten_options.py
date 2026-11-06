"""
A request rewritten from an OPTIONS is refused (scrudful 0.10). scoped-rbac
checks scrudful's per-method copies of an OPTIONS, recognized by a method that
differs from the request line's ``OPTIONS``, without their (absent) body. A real
request arriving like that, as a method-override middleware makes one, must
not get those checks: each front end refuses it where it enters.
"""

import json

import pytest
from django.conf import settings
from django.test import Client, override_settings

from scoped_rbac.models import Role

from .helpers import ROLE, grant, make_role
from .semantic.exchanges import MOUNTS

pytestmark = pytest.mark.django_db

FRONT_ENDS = ["drf", "ninja"]


class MethodOverride:
    """Sets ``request.method`` from ``X-HTTP-Method-Override``, on any method."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        override = request.headers.get("X-HTTP-Method-Override")
        if override:
            request.method = override.upper()
        return self.get_response(request)


@pytest.fixture(autouse=True)
def method_override():
    middleware = [*settings.MIDDLEWARE, f"{__name__}.MethodOverride"]
    with override_settings(MIDDLEWARE=middleware):
        yield


def options_as(client, front_end, method, path, body=None):
    return client.generic(
        "OPTIONS",
        MOUNTS[front_end] + path,
        json.dumps(body or {}),
        content_type="application/json",
        HTTP_X_HTTP_METHOD_OVERRIDE=method,
    )


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_post_rewritten_from_an_options_is_refused(front_end, user):
    grant(user, {"http.POST": [ROLE]}, "A")
    client = Client()
    client.force_login(user)
    before = Role.objects.count()

    # Into "B", where the user may not create: the body is what is refused,
    # and a rewritten OPTIONS would skip reading it.
    got = options_as(
        client,
        front_end,
        "POST",
        "scoped-rbac/roles/",
        {"rbac_context": "B", "definition": {}},
    )

    assert got.status_code == 403, got.content
    assert json.loads(got.content)["code"] == "permission_denied"
    assert Role.objects.count() == before


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE", "GET"])
def test_any_method_rewritten_from_an_options_is_refused(front_end, user, method):
    grant(user, {m: [ROLE] for m in ("http.GET", "http.PUT", "http.DELETE")}, "A")
    role = make_role({}, "A")
    client = Client()
    client.force_login(user)

    got = options_as(client, front_end, method, f"scoped-rbac/roles/{role.pk}/")

    assert got.status_code == 403, got.content
    assert Role.objects.filter(pk=role.pk).exists()


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_an_anonymous_rewritten_options_is_401(front_end):
    got = options_as(Client(), front_end, "POST", "scoped-rbac/roles/")

    assert got.status_code == 401, got.content


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_an_options_the_middleware_leaves_alone_is_answered(front_end, user):
    client = Client()
    client.force_login(user)

    got = client.options(MOUNTS[front_end] + "scoped-rbac/roles/")

    assert got.status_code == 204
