"""
A refusal says why, on both front ends (#73): a 401 or 403 problem carries
``reasons``, the messages of the requester's conditions that did not allow it.
A hidden object's 404 carries none, and a refusal without messages answers as
before.
"""

import sys
import types

import pytest
from django.test import override_settings
from django.urls import include, path
from ninja import NinjaAPI
from rest_framework.permissions import AllowAny
from scrudful.ninja import ScrudfulRouter
from scrudful.rest_framework import hsr_urls

from scoped_rbac import conf
from scoped_rbac.ninja import install_error_handlers
from scoped_rbac.permissions import IsAuthorized

from . import urls as test_urls
from . import worked_example
from .helpers import (
    EXAMPLE,
    PERMISSION_DENIED,
    NamedModelViewSet,
    call_view,
    grant,
    problem_body,
    user_link,
    with_permissions,
)
from .models import ExampleAccessControlledModel
from .semantic.exchanges import call

pytestmark = pytest.mark.django_db

FRONT_ENDS = ["drf", "ninja"]
PATH = "example/example-access-controlled-models/"
MESSAGE = "Only the named user may change it."
NAMED_ONLY = {"condition": "requester.iri == name", "message": MESSAGE}
ANY_IF_MATCH = {"If-Match": "*"}

#: Whose name a PUT's body gives: another's (refused by the request check, on
#: the body) or the requester's (refused by the object check, on the stored
#: object, another's).
BODY_NAMES = ["another", "requester"]


def make(name):
    return ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")


def detail(obj):
    return f"{PATH}{obj.pk}/"


def grant_named_put(user, *, condition=NAMED_ONLY, read=True):
    """`user` may PUT an object of the worked example in "A" on `condition`,
    and (`read`) GET any."""
    definition = {"http.PUT": {EXAMPLE: condition}}
    if read:
        definition["http.GET"] = [EXAMPLE]
    grant(user, definition, "A")


def put(front_end, user, obj, name, **kwargs):
    body = {"rbac_context": "A", "name": name}
    return call(
        front_end, user, "PUT", detail(obj), json=body, headers=ANY_IF_MATCH, **kwargs
    )


def body_name(user, whose):
    return "other" if whose == "another" else user_link(user)


@pytest.fixture
def other():
    return make("other")


@pytest.fixture
def anonymous_named_put(settings):
    """The anonymous user may PUT on `NAMED_ONLY`, and GET any, in "A"."""
    settings.SCOPED_RBAC = {
        **settings.SCOPED_RBAC,
        "POLICY_FOR_UNAUTHENTICATED": {
            "A": {"http.PUT": [{EXAMPLE: NAMED_ONLY}], "http.GET": [EXAMPLE]}
        },
    }


@pytest.mark.parametrize("whose", BODY_NAMES)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_403_carries_reasons(front_end, whose, user, other):
    grant_named_put(user)
    got = put(front_end, user, other, body_name(user, whose))
    assert got.status == 403, got
    assert got.body["reasons"] == [MESSAGE]
    assert got.body["code"] == "permission_denied"
    assert got.body["detail"] == PERMISSION_DENIED


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_401_carries_reasons(front_end, anonymous_named_put, other):
    got = put(front_end, None, other, "other")
    assert got.status == 401, got
    assert got.body["reasons"] == [MESSAGE]
    assert got.body["code"] == "not_authenticated"


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_hidden_404_carries_no_reasons(front_end, user, other):
    grant_named_put(user, read=False)
    got = put(front_end, user, other, user_link(user))
    assert got.status == 404, got
    assert "reasons" not in got.body


@pytest.mark.parametrize("whose", BODY_NAMES)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_no_messages_no_member(front_end, whose, user, other):
    grant_named_put(user, condition={"condition": "requester.iri == name"})
    got = put(front_end, user, other, body_name(user, whose))
    assert got.status == 403, got
    assert got.body == {
        "type": "about:blank",
        "title": "Forbidden",
        "status": 403,
        "detail": PERMISSION_DENIED,
        "code": "permission_denied",
    }


@pytest.mark.parametrize("whose", BODY_NAMES)
def test_both_front_ends_answer_alike(whose, user, other):
    grant_named_put(user)
    name = body_name(user, whose)
    drf = put("drf", user, other, name)
    assert drf.status == 403, drf
    assert "reasons" in drf.body
    assert drf == put("ninja", user, other, name)


def test_both_front_ends_answer_the_anonymous_alike(anonymous_named_put, other):
    drf = put("drf", None, other, "other")
    assert drf.status == 401, drf
    assert "reasons" in drf.body
    assert drf == put("ninja", None, other, "other")


@pytest.fixture
def uniform_errors_off(settings, monkeypatch):
    """Both mounts with ``UNIFORM_ERRORS`` off: DRF reads it per request; ninja
    when its error handlers are installed, so its mount is an API built with
    it off."""
    settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "UNIFORM_ERRORS": False}
    native = NinjaAPI(
        urls_namespace="refusal-reasons-native",
        default_router=ScrudfulRouter(),
        docs_url=None,
    )
    native.add_router(PATH, worked_example.ninja_router())
    install_error_handlers(native)
    module = types.ModuleType("tests.refusal_reasons_native_urls")
    module.urlpatterns = [
        path("drf/", include((test_urls.drf_patterns, "drf"), namespace="drf")),
        path("ninja/", native.urls),
        path("", include(hsr_urls())),
    ]
    monkeypatch.setitem(sys.modules, module.__name__, module)
    with override_settings(ROOT_URLCONF=module.__name__):
        assert not conf.uniform_errors_enabled("ninja")
        yield


@pytest.mark.parametrize("whose", BODY_NAMES)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_reasons_without_uniform_errors(
    front_end, whose, user, other, uniform_errors_off
):
    grant_named_put(user)
    got = put(front_end, user, other, body_name(user, whose))
    assert got.status == 403, got
    assert got.headers["Content-Type"] == "application/json", got
    assert got.body == {"detail": PERMISSION_DENIED, "reasons": [MESSAGE]}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_anonymous_reasons_without_uniform_errors(
    front_end, anonymous_named_put, other, uniform_errors_off
):
    got = put(front_end, None, other, "other")
    assert got.status == 401, got
    assert got.body["reasons"] == [MESSAGE]


def test_composed_permission_still_ors(user, other):
    grant_named_put(user)
    body = {"rbac_context": "A", "name": user_link(user)}
    headers = {"HTTP_IF_MATCH": "*"}
    alone = with_permissions(NamedModelViewSet, IsAuthorized)
    refused = call_view(alone, user, "put", body, pk=other.pk, headers=headers)
    assert refused.status_code == 403, refused.content
    assert problem_body(refused)["reasons"] == [MESSAGE]

    either = with_permissions(NamedModelViewSet, IsAuthorized | AllowAny)
    allowed = call_view(either, user, "put", body, pk=other.pk, headers=headers)
    assert allowed.status_code == 200, allowed.content
    other.refresh_from_db()
    assert other.name == user_link(user)
