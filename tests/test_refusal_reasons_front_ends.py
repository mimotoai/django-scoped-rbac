"""
A refusal says why, on both front ends (#73): a 401 or 403 problem carries
``reasons``, the messages of the requester's conditions that did not allow it.
A hidden object's 404 carries none, and a refusal without messages answers as
before.
"""

import logging
import sys
import types

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import Client, override_settings
from django.urls import include, path
from ninja import NinjaAPI
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AllowAny
from rest_framework.test import APIRequestFactory, force_authenticate
from scrudful.ninja import ScrudfulRouter
from scrudful.rest_framework import hsr_urls

from scoped_rbac import access, conf
from scoped_rbac.ninja import install_error_handlers
from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.policy import RootPolicy

from . import urls as test_urls
from . import worked_example
from .helpers import (
    EXAMPLE,
    MULTI,
    PERMISSION_DENIED,
    DenyAll,
    NamedModelViewSet,
    call_view,
    grant,
    multi,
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


# The record is cleared around DRF's checks (DRF), so a refusal after them
# carries none; within a check, a known limitation (see the xfail test).


def call_with_record(viewset, user, method, data, pk, stale=()):
    """`call_view`, on a request whose record of reasons is `stale` before the
    view runs."""
    request = getattr(APIRequestFactory(), method)(
        "/", data, format="json", HTTP_IF_MATCH="*"
    )
    force_authenticate(request, user=user)
    access.record_reasons(request, stale)
    action = {"put": "update", "delete": "destroy"}[method]
    return viewset.as_view({method: action})(request, pk=str(pk)).render()


@pytest.mark.xfail(
    strict=True,
    reason="known limitation (#78): the record of reasons is cleared around DRF's "
    "whole check, not before each permission, so a later permission refusing "
    "without reasons of its own, after AllowAny overruled IsAuthorized, carries "
    "IsAuthorized's overruled reasons",
)
def test_a_later_permission_refusing_carries_no_overruled_reasons(user, other):
    # The correct answer: DenyAll refuses without reasons of its own, so the
    # 403 carries none, not the requester's own policy's messages that
    # AllowAny overruled.
    grant_named_put(user)
    view = with_permissions(NamedModelViewSet, IsAuthorized | AllowAny, DenyAll)
    body = {"rbac_context": "A", "name": "zzz"}
    refused = call_with_record(view, user, "put", body, other.pk)
    assert refused.status_code == 403, refused.content
    assert "reasons" not in problem_body(refused)


class RefusedUpdate(NamedModelViewSet):
    permission_classes = [IsAuthorized | AllowAny]

    def perform_update(self, serializer, **save_kwargs):
        raise PermissionDenied()


def test_a_refusal_after_the_checks_carries_no_reasons(user, other):
    grant_named_put(user)
    body = {"rbac_context": "A", "name": "zzz"}
    refused = call_with_record(RefusedUpdate, user, "put", body, other.pk)
    assert refused.status_code == 403, refused.content
    assert "reasons" not in problem_body(refused)
    other.refresh_from_db()
    assert other.name == "other"


def test_each_permission_starts_without_reasons(user, other):
    view = with_permissions(NamedModelViewSet, DenyAll)
    refused = call_with_record(view, user, "put", {}, other.pk, stale=("Stale.",))
    assert refused.status_code == 403, refused.content
    assert "reasons" not in problem_body(refused)


# An allowed request never explains: the reasons of a refusal it overcame
# are not computed (#73's anti-goal, "no cost on an allowed request").


@pytest.fixture
def explains(monkeypatch):
    """The calls of `access.refusal_reasons` and `RootPolicy.explain`, counted
    (each still answers)."""
    calls = []
    refusal_reasons = access.refusal_reasons
    explain = RootPolicy.explain

    def counted_reasons(*args, **kwargs):
        calls.append("refusal_reasons")
        return refusal_reasons(*args, **kwargs)

    def counted_explain(self, *args, **kwargs):
        calls.append("explain")
        return explain(self, *args, **kwargs)

    monkeypatch.setattr(access, "refusal_reasons", counted_reasons)
    monkeypatch.setattr(RootPolicy, "explain", counted_explain)
    return calls


REFUSING = {"condition": "requester.iri == 'nobody'", "message": MESSAGE}
MULTI_PATH = "example/example-with-multiple-contexts/"


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_context_allowing_an_object_explains_none(front_end, user, explains):
    """Context ``A`` of the object refuses, ``B`` allows: before the save,
    after it, and for a read."""
    grant(user, {"http.GET": [MULTI], "http.PATCH": {MULTI: REFUSING}}, "A")
    grant(user, {"http.GET": [MULTI], "http.PATCH": [MULTI]}, "B")
    obj = multi("A", "B")
    got = call(
        front_end,
        user,
        "PATCH",
        f"{MULTI_PATH}{obj.pk}/",
        json={"context_1": "A"},
        headers=ANY_IF_MATCH,
    )
    assert got.status == 200, got
    assert call(front_end, user, "GET", f"{MULTI_PATH}{obj.pk}/").status == 200
    assert explains == []


def test_an_overruled_is_authorized_explains_none(user, other, explains):
    grant(user, {"http.GET": [EXAMPLE], "http.DELETE": {EXAMPLE: NAMED_ONLY}}, "A")
    view = with_permissions(NamedModelViewSet, IsAuthorized | AllowAny)
    allowed = call_with_record(view, user, "delete", None, other.pk)
    assert allowed.status_code == 204, allowed.content
    assert explains == []


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_options_probes_explain_none(front_end, user, other, explains):
    grant(user, {"http.GET": [EXAMPLE], "http.DELETE": {EXAMPLE: NAMED_ONLY}}, "A")
    got = call(front_end, user, "OPTIONS", detail(other))
    assert got.status == 204, got
    assert "DELETE" not in got.headers["Allow"], got
    assert explains == []


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_conditional_list_explains_none(front_end, user, other, explains):
    make(user_link(user))
    grant(user, {"http.GET": {EXAMPLE: NAMED_ONLY, EXAMPLE + "/list": NAMED_ONLY}}, "A")
    got = call(front_end, user, "GET", PATH)
    assert got.status == 200, got
    assert len(got.body["content"]) == 1
    assert explains == []


# The reasons of a refusal are computed before DRF marks the request's
# transaction for rollback (ATOMIC_REQUESTS): computing them may query.


@pytest.fixture
def atomic_requests(monkeypatch):
    """The default database with ``ATOMIC_REQUESTS``, for this test only."""
    monkeypatch.setitem(connection.settings_dict, "ATOMIC_REQUESTS", True)


def querying_hook(request, *, permission, context, resource):
    """An application's hook reading the database (e.g. memberships)."""
    get_user_model().objects.filter(pk=request.user.pk).exists()
    return access.default_request_fields(
        request, permission=permission, context=context, resource=resource
    )


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_querying_to_cel_refusal_carries_reasons_under_atomic_requests(
    front_end, user, other, atomic_requests, monkeypatch
):
    def to_cel(self):
        # E.g. a field read through a relation.
        ExampleAccessControlledModel.objects.filter(pk=self.pk).exists()
        return {"name": self.name}

    monkeypatch.setattr(ExampleAccessControlledModel, "to_cel", to_cel, raising=False)
    grant_named_put(user)
    client = Client(raise_request_exception=False)
    got = put(front_end, user, other, user_link(user), client=client)
    assert got.status == 403, got
    assert got.body["reasons"] == [MESSAGE]


@pytest.mark.parametrize("whose", BODY_NAMES)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_querying_hook_refusal_logs_no_error_under_atomic_requests(
    front_end, whose, user, other, settings, atomic_requests, caplog
):
    settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "REQUEST_FIELDS": querying_hook}
    grant_named_put(user)
    caplog.set_level(logging.ERROR)
    got = put(front_end, user, other, body_name(user, whose))
    assert got.status == 403, got
    assert got.body["reasons"] == [MESSAGE]
    assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []
